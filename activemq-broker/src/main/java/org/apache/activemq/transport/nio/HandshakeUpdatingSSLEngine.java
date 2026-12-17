/**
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

package org.apache.activemq.transport.nio;

import java.io.IOException;
import java.nio.ByteBuffer;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSession;

import org.apache.activemq.transport.Transport;
import org.apache.activemq.transport.tcp.TimeStampStream;

/**
 * SSLEngine used by the broker for the NIO SSL transports it hands an already
 * negotiated engine to (the STOMP, MQTT and AMQP transports detected by the
 * auto+nio+ssl transport). Those transports read through the client
 * NIOSSLTransport, which does not process the handshake updates requested by
 * the peer after the initial handshake (TLSv1.2 renegotiation and TLSv1.3
 * KeyUpdate messages), so the connection could be stalled in NEED_TASK /
 * NEED_WRAP and the SSLEngine could accumulate pending updates.
 *
 * This engine processes those updates while unwrapping: it runs the delegated
 * tasks, flushes the handshake messages the engine needs to send through the
 * output stream of the transport and then continues reading.
 *
 * @see <a href="https://www.cve.org/CVERecord?id=CVE-2026-39304">CVE-2026-39304</a>
 */
public class HandshakeUpdatingSSLEngine extends SSLEngine {

    // Upper bound of consecutive handshake updates processed without reading
    // new data, so an engine that does not advance can not spin the reader
    static final int MAX_HANDSHAKE_UPDATES = 64;

    private final SSLEngine delegate;
    private volatile Transport transport;
    private volatile boolean established;

    public HandshakeUpdatingSSLEngine(SSLEngine delegate) {
        this(delegate, true);
    }

    public HandshakeUpdatingSSLEngine(SSLEngine delegate, boolean established) {
        super(delegate.getPeerHost(), delegate.getPeerPort());
        this.delegate = delegate;
        this.established = established;
    }

    /**
     * @param transport
     *        the transport reading through this engine, its output stream is
     *        used to send the handshake messages of the updates
     */
    public void setTransport(Transport transport) {
        this.transport = transport;
    }

    @Override
    public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) throws SSLException {
        SSLEngineResult result = delegate.unwrap(src, dsts, offset, length);
        if (!established) {
            if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
                established = true;
            }
            return result;
        }
        int consumed = result.bytesConsumed();
        int produced = result.bytesProduced();

        try {
            int updates = 0;
            /*
             * The peer may be waiting for us to process a handshake update
             * (either KeyUpdate for TLSv1.3 or renegotiation for TLSv1.2), so
             * check and process any handshake updates. If the handshake status
             * was updated and no application data was read yet, read again as
             * the next records may now be readable.
             */
            while (result.getStatus() == Status.OK && updates < MAX_HANDSHAKE_UPDATES && handleHandshakeUpdate()) {
                updates++;
                if (produced == 0 && src.hasRemaining()) {
                    result = delegate.unwrap(src, dsts, offset, length);
                    consumed += result.bytesConsumed();
                    produced += result.bytesProduced();
                    if (result.bytesConsumed() > 0) {
                        updates = 0;
                    }
                }
            }
        } catch (SSLException e) {
            throw e;
        } catch (IOException e) {
            throw new SSLException(e);
        }

        HandshakeStatus handshakeStatus;
        if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
            // keep FINISHED so the transport completes the handshake
            handshakeStatus = HandshakeStatus.FINISHED;
        } else {
            handshakeStatus = delegate.getHandshakeStatus();
            // Handshake renegotiation can happen concurrently with application data
            // reads, so data may have been read while the handshake still needs to
            // unwrap; report it as readable so the transport processes the data
            if (handshakeStatus == HandshakeStatus.NEED_UNWRAP && produced > 0) {
                handshakeStatus = HandshakeStatus.NOT_HANDSHAKING;
            }
        }

        return new SSLEngineResult(result.getStatus(), handshakeStatus, consumed, produced);
    }

    /**
     * Checks if the connection is waiting for the broker to process an update
     * to continue with handshaking and processes the necessary updates
     *
     * @return True if the handshake status was updated
     * @throws IOException if an error occurs during processing
     */
    protected boolean handleHandshakeUpdate() throws IOException {
        switch (delegate.getHandshakeStatus()) {
            // For NEED_TASK, process any outstanding tasks needed to continue the
            // handshake negotiation
            case NEED_TASK:
                Runnable task;
                while ((task = delegate.getDelegatedTask()) != null) {
                    task.run();
                }
                return true;
            // For NEED_WRAP, call write with a 0 size buffer which will flush any
            // pending handshaking updates even if there is no application data to write
            case NEED_WRAP:
                NIOOutputStream outputStream = getOutputStream();
                if (outputStream == null) {
                    return false;
                }
                outputStream.write(ByteBuffer.allocate(0));
                return true;
            default:
                return false;
        }
    }

    private NIOOutputStream getOutputStream() {
        Transport transport = this.transport;
        if (transport != null) {
            TimeStampStream stream = transport.narrow(TimeStampStream.class);
            if (stream instanceof NIOOutputStream) {
                return (NIOOutputStream) stream;
            }
        }
        return null;
    }

    @Override
    public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) throws SSLException {
        SSLEngineResult result = delegate.wrap(srcs, offset, length, dst);
        if (result.getHandshakeStatus() == HandshakeStatus.FINISHED) {
            established = true;
        }
        return result;
    }

    @Override
    public Runnable getDelegatedTask() {
        return delegate.getDelegatedTask();
    }

    @Override
    public void closeInbound() throws SSLException {
        delegate.closeInbound();
    }

    @Override
    public boolean isInboundDone() {
        return delegate.isInboundDone();
    }

    @Override
    public void closeOutbound() {
        delegate.closeOutbound();
    }

    @Override
    public boolean isOutboundDone() {
        return delegate.isOutboundDone();
    }

    @Override
    public String[] getSupportedCipherSuites() {
        return delegate.getSupportedCipherSuites();
    }

    @Override
    public String[] getEnabledCipherSuites() {
        return delegate.getEnabledCipherSuites();
    }

    @Override
    public void setEnabledCipherSuites(String[] suites) {
        delegate.setEnabledCipherSuites(suites);
    }

    @Override
    public String[] getSupportedProtocols() {
        return delegate.getSupportedProtocols();
    }

    @Override
    public String[] getEnabledProtocols() {
        return delegate.getEnabledProtocols();
    }

    @Override
    public void setEnabledProtocols(String[] protocols) {
        delegate.setEnabledProtocols(protocols);
    }

    @Override
    public SSLSession getSession() {
        return delegate.getSession();
    }

    @Override
    public SSLSession getHandshakeSession() {
        return delegate.getHandshakeSession();
    }

    @Override
    public void beginHandshake() throws SSLException {
        delegate.beginHandshake();
    }

    @Override
    public HandshakeStatus getHandshakeStatus() {
        return delegate.getHandshakeStatus();
    }

    @Override
    public void setUseClientMode(boolean mode) {
        delegate.setUseClientMode(mode);
    }

    @Override
    public boolean getUseClientMode() {
        return delegate.getUseClientMode();
    }

    @Override
    public void setNeedClientAuth(boolean need) {
        delegate.setNeedClientAuth(need);
    }

    @Override
    public boolean getNeedClientAuth() {
        return delegate.getNeedClientAuth();
    }

    @Override
    public void setWantClientAuth(boolean want) {
        delegate.setWantClientAuth(want);
    }

    @Override
    public boolean getWantClientAuth() {
        return delegate.getWantClientAuth();
    }

    @Override
    public void setEnableSessionCreation(boolean flag) {
        delegate.setEnableSessionCreation(flag);
    }

    @Override
    public boolean getEnableSessionCreation() {
        return delegate.getEnableSessionCreation();
    }

    @Override
    public SSLParameters getSSLParameters() {
        return delegate.getSSLParameters();
    }

    @Override
    public void setSSLParameters(SSLParameters params) {
        delegate.setSSLParameters(params);
    }
}
