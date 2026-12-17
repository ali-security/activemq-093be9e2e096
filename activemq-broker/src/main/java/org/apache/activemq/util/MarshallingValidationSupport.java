/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.activemq.util;

import java.io.ByteArrayInputStream;
import java.io.DataInputStream;
import java.io.EOFException;
import java.io.FilterInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.zip.InflaterInputStream;
import java.util.zip.ZipException;

import javax.jms.JMSException;
import javax.jms.MessageEOFException;
import javax.jms.MessageFormatException;

import org.apache.activemq.command.ActiveMQBytesMessage;
import org.apache.activemq.command.ActiveMQMapMessage;
import org.apache.activemq.command.ActiveMQStreamMessage;
import org.apache.activemq.command.ActiveMQTextMessage;
import org.apache.activemq.command.Message;
import org.apache.activemq.filter.MessageEvaluationContext;

/**
 * Validates the still marshalled state of a {@link Message} before the broker accepts it.
 * <p>
 * The message properties, and the bodies of map, text and stream messages, are lazily
 * unmarshalled by {@link MarshallingSupport}, which pre-allocates maps, lists, arrays and
 * strings using the sizes encoded in the data and recurses into nested maps and lists without
 * a limit. A crafted message that declares huge sizes, or nests maps and lists very deeply,
 * exhausts the broker heap (or stack) once anything on the broker unmarshals it, for example
 * while evaluating a selector, converting the message for another protocol or browsing it.
 * <p>
 * The validation walks the encoded data without allocating anything based on a declared size,
 * and rejects data where a declared size is greater than the bytes remaining in the data, or
 * where maps and lists are nested deeper than {@link #DEFAULT_MAX_DEPTH}.
 * <p>
 * A compressed body is inflated (without keeping the inflated data) and rejected when it
 * inflates to more than {@link #getMaxInflatedBodySize()} bytes or is not valid zlib data; the
 * inflated map, text or stream is then validated the same way as an uncompressed one, and the
 * length declared by a compressed bytes message must not be greater than its inflated size.
 */
public final class MarshallingValidationSupport {

    /**
     * The maximum depth of nested maps and lists, the top level map or list being at depth 0.
     */
    public static final int DEFAULT_MAX_DEPTH = Byte.MAX_VALUE;

    /**
     * System property overriding {@link #DEFAULT_MAX_INFLATED_BODY_SIZE}, in bytes.
     */
    public static final String MAX_INFLATED_BODY_SIZE_PROPERTY = "org.apache.activemq.broker.maxInflatedBodySize";

    /**
     * The default maximum number of bytes a compressed message body may inflate to (100 MB).
     */
    public static final long DEFAULT_MAX_INFLATED_BODY_SIZE = 100L * 1024 * 1024;

    /**
     * System property that, when set to {@code false}, turns off the validation of messages as
     * they are received by a transport connection. Messages are still validated before the
     * broker unmarshals them.
     */
    public static final String VALIDATE_INBOUND_MESSAGES_PROPERTY = "org.apache.activemq.broker.validateInboundMessages";

    private MarshallingValidationSupport() {}

    /**
     * @return true unless the {@link #VALIDATE_INBOUND_MESSAGES_PROPERTY} system property is false
     */
    public static boolean isInboundValidationEnabled() {
        return !"false".equalsIgnoreCase(System.getProperty(VALIDATE_INBOUND_MESSAGES_PROPERTY));
    }

    /**
     * @return the maximum number of bytes a compressed body may inflate to
     */
    public static long getMaxInflatedBodySize() {
        Long size = Long.getLong(MAX_INFLATED_BODY_SIZE_PROPERTY);
        return size != null && size > 0 ? size : DEFAULT_MAX_INFLATED_BODY_SIZE;
    }

    /**
     * Validates a message received by the broker, so that a message that can not be safely
     * unmarshalled is rejected before anything on the broker reads it.
     *
     * @param message the message to validate
     * @throws MessageFormatException if the message can not be safely unmarshalled
     */
    public static void validateInboundMessage(Message message) throws MessageFormatException {
        try {
            validateMessage(message);
        } catch (IOException e) {
            throw rejected(message, e);
        }
    }

    /**
     * Validates the marshalled properties of a message received by the broker before they are
     * unmarshalled.
     *
     * @param message the message to validate
     * @throws MessageFormatException if the properties can not be safely unmarshalled
     */
    public static void validateInboundProperties(Message message) throws MessageFormatException {
        try {
            validateProperties(message);
        } catch (IOException e) {
            throw rejected(message, e);
        }
    }

    private static MessageFormatException rejected(Message message, IOException e) {
        MessageFormatException error = new MessageFormatException(
                "Rejected message " + message.getMessageId() + ": " + e.getMessage());
        error.setLinkedException(e);
        error.initCause(e);
        message.setMarshalledProperties(null);
        message.setContent(null);
        return error;
    }

    /**
     * Validates the marshalled properties of the message and, for map, text and stream messages,
     * the marshalled body, inflating it first when compressed. For a compressed bytes message the
     * declared length is checked against the inflated size.
     *
     * @param message the message to validate
     * @throws IOException if the marshalled state can not be safely unmarshalled
     */
    public static void validateMessage(Message message) throws IOException {
        try {
            validatePrimitiveMap(message.getMarshalledProperties());

            ByteSequence content = message.getContent();
            if (content == null) {
                return;
            }
            if (message instanceof ActiveMQMapMessage) {
                validatePrimitiveMap(bodyInput(message, content), DEFAULT_MAX_DEPTH);
            } else if (message instanceof ActiveMQTextMessage) {
                validateUTF8(bodyInput(message, content));
            } else if (message instanceof ActiveMQStreamMessage) {
                validatePrimitiveStream(bodyInput(message, content));
            } else if (message instanceof ActiveMQBytesMessage && message.isCompressed()) {
                validateCompressedBytes(content);
            }
        } catch (IOException e) {
            throw invalid(e);
        }
    }

    // The input the body is read from: the content itself, or the inflated content when compressed
    private static DataInputStream bodyInput(Message message, ByteSequence content) throws IOException {
        if (!message.isCompressed()) {
            return createDataInput(content);
        }
        long inflatedSize = inflatedSize(content.getData(), content.getOffset(), content.getLength());
        InputStream inflated = new InflaterInputStream(
                new ByteArrayInputStream(content.getData(), content.getOffset(), content.getLength()));
        return new DataInputStream(new KnownLengthInputStream(inflated, inflatedSize));
    }

    // A compressed bytes message holds the length of the body (4 bytes, big endian) followed by the
    // zlib data; the length is used to allocate the buffer the body is inflated into.
    private static void validateCompressedBytes(ByteSequence content) throws IOException {
        if (content.getLength() < 4) {
            throw new ActiveMQUnmarshalEOFException("Compressed bytes body is too short");
        }
        DataInputStream in = createDataInput(content);
        int declared = in.readInt();
        long inflatedSize = inflatedSize(content.getData(), content.getOffset() + 4, content.getLength() - 4);
        if (declared < 0 || declared > inflatedSize) {
            throw new ActiveMQUnmarshalEOFException("Compressed bytes body declares length " + declared
                    + " but inflates to " + inflatedSize + " bytes");
        }
    }

    // Inflates the data with a fixed size buffer, counting the bytes, and fails when it inflates to
    // more than the maximum or is not valid zlib data.
    static long inflatedSize(byte[] data, int offset, int length) throws IOException {
        long max = getMaxInflatedBodySize();
        long total = 0;
        byte[] buffer = new byte[8 * 1024];
        InflaterInputStream in = new InflaterInputStream(new ByteArrayInputStream(data, offset, length));
        try {
            int read;
            while ((read = in.read(buffer)) != -1) {
                total += read;
                if (total > max) {
                    throw new ActiveMQUnmarshalEOFException("Compressed body inflates to more than the maximum of "
                            + max + " bytes");
                }
            }
        } catch (ZipException e) {
            throw new ActiveMQUnmarshalEOFException("Invalid compressed body: " + e.getMessage());
        } catch (EOFException e) {
            if (e instanceof ActiveMQUnmarshalEOFException) {
                throw e;
            }
            throw new ActiveMQUnmarshalEOFException("Truncated compressed body");
        } finally {
            in.close();
        }
        return total;
    }

    /**
     * Validates the marshalled properties of the message.
     *
     * @param message the message to validate
     * @throws IOException if the properties can not be safely unmarshalled
     */
    public static void validateProperties(Message message) throws IOException {
        try {
            validatePrimitiveMap(message.getMarshalledProperties());
        } catch (IOException e) {
            throw invalid(e);
        }
    }

    /**
     * Validates what a selector unmarshals from the message being evaluated: the marshalled
     * properties and, for XPath selectors, the body of a text message that is not compressed.
     *
     * @param context the evaluation context of the message
     * @throws JMSException a MessageFormatException if the message can not be safely unmarshalled
     */
    public static void validateSelectorInput(MessageEvaluationContext context) throws JMSException {
        try {
            Message message = context.getMessage();
            if (message == null) {
                return;
            }
            validateProperties(message);
            if (message instanceof ActiveMQTextMessage && message.getContent() != null) {
                try {
                    validateUTF8(bodyInput(message, message.getContent()));
                } catch (IOException e) {
                    throw invalid(e);
                }
            }
        } catch (IOException e) {
            MessageFormatException error = new MessageFormatException(e.getMessage());
            error.setLinkedException(e);
            throw error;
        }
    }

    // report every validation failure as an ActiveMQUnmarshalEOFException
    private static ActiveMQUnmarshalEOFException invalid(IOException e) {
        if (e instanceof ActiveMQUnmarshalEOFException) {
            return (ActiveMQUnmarshalEOFException) e;
        }
        return new ActiveMQUnmarshalEOFException("Invalid marshalled data: " + e);
    }

    /**
     * Creates a new MessageFormatIOException by wrapping the existing throwable.
     * This will only wrap the exception if the throwable contains a message format
     * error as the root cause
     *
     * @param error original exception
     * @return MessageFormatIOException if a message format error, else null
     */
    public static MessageFormatIOException createMessageFormatException(Throwable error) {
        if (error instanceof MessageFormatIOException) {
            return (MessageFormatIOException) error;
        } else if (containsMessageFormatError(error)) {
            return new MessageFormatIOException(error);
        }
        return null;
    }

    /*
     * Check if this throwable contains a message format error.
     * This will check the root cause and any linked exceptions as well
     * if the exception is a JMSException
     */
    private static boolean containsMessageFormatError(Throwable error) {
        if (error == null) {
            return false;
        }

        Throwable cause = getRootCause(error);
        return isMessageFormatError(cause) ||
                error instanceof JMSException && isMessageFormatError(((JMSException) error).getLinkedException());
    }

    /*
     * Checks if the error is considered an error with the format of the message:
     * the ActiveMQUnmarshalEOFException thrown by the validation as well as JMS
     * specific exceptions that indicate corruption/read problems such as
     * MessageFormatException and MessageEOFException.
     */
    private static boolean isMessageFormatError(Throwable error) {
        if (error == null) {
            return false;
        }

        return error instanceof ActiveMQUnmarshalEOFException ||
                error instanceof MessageFormatException ||
                error instanceof MessageEOFException;
    }

    private static Throwable getRootCause(final Throwable throwable) {
        final List<Throwable> list = new ArrayList<>();
        Throwable current = throwable;
        while (current != null && !list.contains(current)) {
            list.add(current);
            current = current.getCause();
        }
        return list.isEmpty() ? null : list.get(list.size() - 1);
    }

    /**
     * Validates data written by {@link MarshallingSupport#marshalPrimitiveMap}.
     *
     * @param data the marshalled map, may be null
     * @throws IOException if the map can not be safely unmarshalled
     */
    public static void validatePrimitiveMap(ByteSequence data) throws IOException {
        if (data != null) {
            validatePrimitiveMap(createDataInput(data), DEFAULT_MAX_DEPTH);
        }
    }

    /**
     * Validates data written by {@link MarshallingSupport#writeUTF8}, as used for the body
     * of a text message.
     *
     * @param data the marshalled string, may be null
     * @throws IOException if the string can not be safely unmarshalled
     */
    public static void validateUTF8(ByteSequence data) throws IOException {
        if (data != null) {
            validateUTF8(createDataInput(data));
        }
    }

    /**
     * Validates the body of a stream message, a sequence of values written by
     * {@link MarshallingSupport}.
     *
     * @param data the marshalled stream, may be null
     * @throws IOException if a value of the stream can not be safely unmarshalled
     */
    public static void validatePrimitiveStream(ByteSequence data) throws IOException {
        if (data != null) {
            validatePrimitiveStream(createDataInput(data));
        }
    }

    // The validation relies on available() returning the exact number of remaining bytes,
    // so the input must be backed by the in memory data.
    private static DataInputStream createDataInput(ByteSequence data) {
        return new DataInputStream(new ByteArrayInputStream(data.getData(), data.getOffset(), data.getLength()));
    }

    static void validatePrimitiveMap(DataInputStream in, int maxDepth) throws IOException {
        validatePrimitiveMap(in, false, maxDepth, 0);
    }

    static void validatePrimitiveList(DataInputStream in, int maxDepth) throws IOException {
        validatePrimitiveList(in, false, maxDepth, 0);
    }

    static void validatePrimitive(DataInputStream in) throws IOException {
        validatePrimitive(in, false, DEFAULT_MAX_DEPTH, 0);
    }

    private static void validatePrimitiveMap(DataInputStream in, boolean force, int maxDepth, int currentDepth) throws IOException {
        // increment after validation, so nested values get the incremented depth
        validateDepth(maxDepth, currentDepth++);

        int size = in.readInt();
        if (size < 0) {
            // a null map
            return;
        }
        // Every entry takes at least one byte, so the number of entries can never be
        // more than the remaining bytes.
        validateBufferSizeRemaining(in, size);
        for (int i = 0; i < size; i++) {
            skipFully(in, validateBufferSizeRemaining(in, in.readUnsignedShort()));
            validatePrimitive(in, force, maxDepth, currentDepth);
        }
    }

    private static void validatePrimitiveList(DataInputStream in, boolean force, int maxDepth, int currentDepth) throws IOException {
        // increment after validation, so nested values get the incremented depth
        validateDepth(maxDepth, currentDepth++);

        int size = validateLength(in, in.readInt());
        while (size-- > 0) {
            validatePrimitive(in, force, maxDepth, currentDepth);
        }
    }

    private static void validatePrimitive(DataInputStream in, boolean force, int maxDepth, int currentDepth) throws IOException {
        byte type = in.readByte();
        switch (type) {
        case MarshallingSupport.NULL:
            break;
        case MarshallingSupport.BYTE_TYPE:
        case MarshallingSupport.BOOLEAN_TYPE:
            skipFully(in, 1);
            break;
        case MarshallingSupport.CHAR_TYPE:
        case MarshallingSupport.SHORT_TYPE:
            skipFully(in, 2);
            break;
        case MarshallingSupport.INTEGER_TYPE:
        case MarshallingSupport.FLOAT_TYPE:
            skipFully(in, 4);
            break;
        case MarshallingSupport.LONG_TYPE:
        case MarshallingSupport.DOUBLE_TYPE:
            skipFully(in, 8);
            break;
        case MarshallingSupport.BYTE_ARRAY_TYPE:
            skipFully(in, validateLength(in, in.readInt()));
            break;
        case MarshallingSupport.STRING_TYPE:
            skipFully(in, validateBufferSizeRemaining(in, in.readUnsignedShort()));
            break;
        case MarshallingSupport.BIG_STRING_TYPE: {
            int length = in.readInt();
            // a nested big string, which is read with readUTF8(), is null when the length is negative
            if (!force || length >= 0) {
                skipFully(in, validateLength(in, length));
            }
            break;
        }
        case MarshallingSupport.MAP_TYPE:
            validatePrimitiveMap(in, true, maxDepth, currentDepth);
            break;
        case MarshallingSupport.LIST_TYPE:
            validatePrimitiveList(in, true, maxDepth, currentDepth);
            break;
        default:
            throw new IOException("Unknown primitive type: " + type);
        }
    }

    static void validateUTF8(DataInputStream in) throws IOException {
        // nothing is allocated when there is no length to read
        if (in.available() >= 4) {
            // a negative length is read as a null string
            validateBufferSizeRemaining(in, in.readInt());
        }
    }

    static void validatePrimitiveStream(DataInputStream in) throws IOException {
        while (in.available() > 0) {
            byte type = in.readByte();
            switch (type) {
            case MarshallingSupport.NULL:
                break;
            case MarshallingSupport.BYTE_TYPE:
            case MarshallingSupport.BOOLEAN_TYPE:
                skipFully(in, 1);
                break;
            case MarshallingSupport.CHAR_TYPE:
            case MarshallingSupport.SHORT_TYPE:
                skipFully(in, 2);
                break;
            case MarshallingSupport.INTEGER_TYPE:
            case MarshallingSupport.FLOAT_TYPE:
                skipFully(in, 4);
                break;
            case MarshallingSupport.LONG_TYPE:
            case MarshallingSupport.DOUBLE_TYPE:
                skipFully(in, 8);
                break;
            case MarshallingSupport.BYTE_ARRAY_TYPE:
                skipFully(in, validateLength(in, in.readInt()));
                break;
            case MarshallingSupport.STRING_TYPE:
                skipFully(in, validateBufferSizeRemaining(in, in.readUnsignedShort()));
                break;
            case MarshallingSupport.BIG_STRING_TYPE: {
                int length = in.readInt();
                // read with readUTF8(), which returns null when the length is negative
                if (length >= 0) {
                    skipFully(in, validateBufferSizeRemaining(in, length));
                }
                break;
            }
            default:
                // A stream message fails to read a value of an unknown type, so the body
                // can not be read (or converted for another protocol) in full.
                throw new IOException("Unknown stream value type: " + type);
            }
        }
    }

    static int validateBufferSizeRemaining(DataInputStream in, int size) throws IOException {
        // The size should never be more than what is remaining to read
        if (size > in.available()) {
            throw new ActiveMQUnmarshalEOFException("Read is greater than remaining available data in the stream");
        }
        return size;
    }

    private static int validateLength(DataInputStream in, int length) throws IOException {
        if (length < 0) {
            throw new ActiveMQUnmarshalEOFException("Invalid negative size: " + length);
        }
        return validateBufferSizeRemaining(in, length);
    }

    private static void validateDepth(int maxDepth, int currentDepth) throws EOFException {
        if (currentDepth > maxDepth) {
            throw new ActiveMQUnmarshalEOFException("Max unmarshaling depth: " + maxDepth + " exceeded, depth: " + currentDepth);
        }
    }

    private static void skipFully(DataInputStream in, int length) throws IOException {
        while (length > 0) {
            int skipped = in.skipBytes(length);
            if (skipped <= 0) {
                throw new EOFException();
            }
            length -= skipped;
        }
    }

    /**
     * An input whose available() is the exact number of bytes still to be read, as the
     * validation relies on, for inflated data whose size was counted beforehand.
     */
    static final class KnownLengthInputStream extends FilterInputStream {

        private long remaining;

        KnownLengthInputStream(InputStream in, long length) {
            super(in);
            this.remaining = length;
        }

        @Override
        public int read() throws IOException {
            int b = super.read();
            if (b >= 0) {
                remaining--;
            }
            return b;
        }

        @Override
        public int read(byte[] b, int off, int len) throws IOException {
            int read = super.read(b, off, len);
            if (read > 0) {
                remaining -= read;
            }
            return read;
        }

        @Override
        public long skip(long n) throws IOException {
            long skipped = super.skip(n);
            if (skipped > 0) {
                remaining -= skipped;
            }
            return skipped;
        }

        @Override
        public int available() {
            return (int) Math.max(0, Math.min(Integer.MAX_VALUE, remaining));
        }

        @Override
        public boolean markSupported() {
            return false;
        }
    }

    /**
     * Signals that a message can not be read because its marshalled data is corrupt.
     */
    public static class MessageFormatIOException extends IOException {

        private static final long serialVersionUID = 1L;

        public MessageFormatIOException(Throwable cause) {
            super(cause);
        }
    }

    /**
     * Thrown when marshalled data declares a size that is greater than the data remaining
     * or nests maps and lists deeper than allowed.
     */
    public static class ActiveMQUnmarshalEOFException extends EOFException {

        private static final long serialVersionUID = 1L;

        public ActiveMQUnmarshalEOFException(String message) {
            super(message);
        }
    }
}
