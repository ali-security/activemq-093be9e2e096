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
package org.apache.activemq.broker;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.util.zip.DeflaterOutputStream;

import javax.transaction.xa.XAException;

import javax.jms.BytesMessage;
import javax.jms.JMSException;
import javax.jms.MapMessage;
import javax.jms.Message;
import javax.jms.MessageConsumer;
import javax.jms.MessageProducer;
import javax.jms.Queue;
import javax.jms.Session;
import javax.jms.StreamMessage;
import javax.jms.TextMessage;

import org.apache.activemq.ActiveMQConnection;
import org.apache.activemq.ActiveMQConnectionFactory;
import org.apache.activemq.broker.region.Destination;
import org.apache.activemq.command.ActiveMQBytesMessage;
import org.apache.activemq.command.ActiveMQMapMessage;
import org.apache.activemq.command.ActiveMQQueue;
import org.apache.activemq.command.ActiveMQTextMessage;
import org.apache.activemq.plugin.StatisticsBrokerPlugin;
import org.apache.activemq.util.ByteSequence;
import org.apache.activemq.util.ByteSequenceData;
import org.apache.activemq.util.MarshallingSupport;
import org.apache.activemq.util.MarshallingValidationSupport;
import org.junit.After;
import org.junit.Test;

/**
 * Messages whose marshalled properties or body (compressed or not) declare sizes greater than
 * the data they hold are rejected when the broker receives them, so nothing on the broker ever
 * unmarshals them, and the producer gets a MessageFormatException.
 */
public class MarshallingValidationInboundTest {

    private static final int CORRUPT_SIZE = 1024 * 1024;

    private BrokerService broker;
    private String connectUri;
    private final ActiveMQQueue queue = new ActiveMQQueue("MarshallingValidationInboundTest");

    private void startBroker(boolean statistics) throws Exception {
        broker = new BrokerService();
        broker.setBrokerName("localhost");
        broker.setPersistent(false);
        broker.setUseJmx(false);
        broker.setAdvisorySupport(false);
        if (statistics) {
            broker.setPlugins(new BrokerPlugin[] {new StatisticsBrokerPlugin()});
        }
        // the messages must be received marshalled, as a remote client sends them
        connectUri = broker.addConnector("tcp://localhost:0").getPublishableConnectString();
        broker.start();
        broker.waitUntilStarted();
    }

    @After
    public void tearDown() throws Exception {
        System.clearProperty(MarshallingValidationSupport.VALIDATE_INBOUND_MESSAGES_PROPERTY);
        if (broker != null) {
            broker.stop();
            broker.waitUntilStopped();
        }
    }

    private ActiveMQConnection createConnection(boolean compression) throws JMSException {
        ActiveMQConnectionFactory factory = new ActiveMQConnectionFactory(connectUri);
        factory.setAlwaysSyncSend(true);
        factory.setUseCompression(compression);
        ActiveMQConnection connection = (ActiveMQConnection) factory.createConnection();
        connection.start();
        return connection;
    }

    @Test(timeout = 60000)
    public void testCorruptMessagesAreRejectedOnSend() throws Exception {
        startBroker(false);
        ActiveMQConnection connection = createConnection(false);
        try {
            Session session = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);
            MessageProducer producer = session.createProducer(queue);

            ActiveMQTextMessage corruptProperties = (ActiveMQTextMessage) session.createTextMessage("corrupt properties");
            corruptProperties.setStringProperty("valid", "false");
            corruptProperties.beforeMarshall(null);
            ByteSequenceData.writeIntBig(corruptProperties.getMarshalledProperties(), CORRUPT_SIZE);
            assertRejected(producer, corruptProperties);

            ActiveMQTextMessage corruptText = (ActiveMQTextMessage) session.createTextMessage("corrupt text");
            corruptText.storeContentAndClear();
            ByteSequenceData.writeIntBig(corruptText.getContent(), CORRUPT_SIZE);
            assertRejected(producer, corruptText);

            MapMessage map = session.createMapMessage();
            map.setString("id", "corrupt map");
            ActiveMQMapMessage corruptMap = (ActiveMQMapMessage) map;
            corruptMap.storeContentAndClear();
            ByteSequenceData.writeIntBig(corruptMap.getContent(), CORRUPT_SIZE);
            assertRejected(producer, corruptMap);

            // compressed map whose inflated data declares far more entries than it holds
            ActiveMQMapMessage compressedMap = (ActiveMQMapMessage) session.createMapMessage();
            ByteArrayOutputStream mapBytes = new ByteArrayOutputStream();
            DataOutputStream mapOut = new DataOutputStream(mapBytes);
            mapOut.writeInt(Integer.MAX_VALUE);
            mapOut.writeUTF("id");
            mapOut.writeByte(MarshallingSupport.NULL);
            compressedMap.setContent(deflate(mapBytes.toByteArray()));
            compressedMap.setCompressed(true);
            assertRejected(producer, compressedMap);

            // compressed bytes message declaring a length greater than its inflated size
            ActiveMQBytesMessage compressedBytes = (ActiveMQBytesMessage) session.createBytesMessage();
            ByteArrayOutputStream bytes = new ByteArrayOutputStream();
            DataOutputStream bytesOut = new DataOutputStream(bytes);
            bytesOut.writeInt(Integer.MAX_VALUE);
            ByteSequence deflated = deflate(new byte[] {1, 2, 3});
            bytesOut.write(deflated.getData(), deflated.getOffset(), deflated.getLength());
            compressedBytes.setContent(new ByteSequence(bytes.toByteArray()));
            compressedBytes.setCompressed(true);
            assertRejected(producer, compressedBytes);

            // nothing was accepted, and the connection is still usable
            Destination destination = broker.getDestination(queue);
            assertEquals(0, destination.getDestinationStatistics().getEnqueues().getCount());
            producer.send(session.createTextMessage("good"));
            MessageConsumer consumer = session.createConsumer(queue);
            TextMessage received = (TextMessage) consumer.receive(5000);
            assertNotNull(received);
            assertEquals("good", received.getText());
            assertNull(consumer.receive(500));
        } finally {
            connection.close();
        }
    }

    @Test(timeout = 60000)
    public void testCompressedMessagesAreAccepted() throws Exception {
        startBroker(false);
        ActiveMQConnection connection = createConnection(true);
        try {
            Session session = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);
            MessageProducer producer = session.createProducer(queue);

            TextMessage text = session.createTextMessage("compressed text");
            text.setStringProperty("prop", "value");
            producer.send(text);

            MapMessage map = session.createMapMessage();
            map.setString("id", "compressed map");
            map.setBytes("bytes", new byte[] {1, 2, 3});
            producer.send(map);

            BytesMessage bytes = session.createBytesMessage();
            bytes.writeBytes(new byte[] {4, 5, 6, 7});
            producer.send(bytes);

            StreamMessage stream = session.createStreamMessage();
            stream.writeString("compressed stream");
            stream.writeBytes(new byte[] {8, 9});
            producer.send(stream);

            MessageConsumer consumer = session.createConsumer(queue);
            TextMessage receivedText = (TextMessage) consumer.receive(5000);
            assertNotNull(receivedText);
            assertTrue(((ActiveMQTextMessage) receivedText).isCompressed());
            assertEquals("compressed text", receivedText.getText());
            assertEquals("value", receivedText.getStringProperty("prop"));

            MapMessage receivedMap = (MapMessage) consumer.receive(5000);
            assertNotNull(receivedMap);
            assertEquals("compressed map", receivedMap.getString("id"));
            assertArrayEquals(new byte[] {1, 2, 3}, receivedMap.getBytes("bytes"));

            BytesMessage receivedBytes = (BytesMessage) consumer.receive(5000);
            assertNotNull(receivedBytes);
            byte[] body = new byte[(int) receivedBytes.getBodyLength()];
            receivedBytes.readBytes(body);
            assertArrayEquals(new byte[] {4, 5, 6, 7}, body);

            StreamMessage receivedStream = (StreamMessage) consumer.receive(5000);
            assertNotNull(receivedStream);
            assertEquals("compressed stream", receivedStream.readString());
            byte[] streamBytes = new byte[2];
            assertEquals(2, receivedStream.readBytes(streamBytes));
            assertArrayEquals(new byte[] {8, 9}, streamBytes);
        } finally {
            connection.close();
        }
    }

    @Test(timeout = 60000)
    public void testStatisticsBrokerValidatesProperties() throws Exception {
        // with the check on receipt turned off the statistics broker must still not unmarshal
        // corrupt properties
        System.setProperty(MarshallingValidationSupport.VALIDATE_INBOUND_MESSAGES_PROPERTY, "false");
        startBroker(true);
        ActiveMQConnection connection = createConnection(false);
        try {
            Session session = connection.createSession(false, Session.AUTO_ACKNOWLEDGE);
            Queue replyTo = session.createTemporaryQueue();
            MessageConsumer consumer = session.createConsumer(replyTo);
            MessageProducer producer = session.createProducer(new ActiveMQQueue("ActiveMQ.Statistics.Broker"));

            ActiveMQTextMessage corrupt = (ActiveMQTextMessage) session.createTextMessage("stats");
            corrupt.setStringProperty("prop", "value");
            corrupt.setJMSReplyTo(replyTo);
            corrupt.beforeMarshall(null);
            ByteSequenceData.writeIntBig(corrupt.getMarshalledProperties(), CORRUPT_SIZE);
            assertRejected(producer, corrupt);
            assertNull(consumer.receive(500));

            Message request = session.createMessage();
            request.setJMSReplyTo(replyTo);
            producer.send(request);
            assertNotNull(consumer.receive(5000));
        } finally {
            connection.close();
        }
    }

    @Test(timeout = 60000)
    public void testCorruptTransactedAsyncSendIsNotUnmarshalled() throws Exception {
        startBroker(false);
        ActiveMQConnection connection = (ActiveMQConnection) new ActiveMQConnectionFactory(connectUri).createConnection();
        connection.start();
        try {
            Session session = connection.createSession(true, Session.SESSION_TRANSACTED);
            MessageProducer producer = session.createProducer(queue);

            ByteArrayOutputStream propertyBytes = new ByteArrayOutputStream();
            DataOutputStream propertyOut = new DataOutputStream(propertyBytes);
            propertyOut.writeInt(1);
            propertyOut.writeUTF("p");
            propertyOut.writeByte(MarshallingSupport.BYTE_ARRAY_TYPE);
            propertyOut.writeInt(Integer.MAX_VALUE - 1024);
            ActiveMQTextMessage corrupt = (ActiveMQTextMessage) session.createTextMessage("corrupt properties");
            corrupt.setMarshalledProperties(new ByteSequence(propertyBytes.toByteArray()));
            producer.send(corrupt);
            try {
                session.commit();
                fail("The transaction should have been marked rollback only");
            } catch (JMSException expected) {
                assertTrue("Unexpected error " + expected, expected.getCause() instanceof XAException);
            }

            producer.send(session.createTextMessage("good"));
            session.commit();
            MessageConsumer consumer = session.createConsumer(queue);
            TextMessage received = (TextMessage) consumer.receive(5000);
            assertNotNull(received);
            assertEquals("good", received.getText());
            session.commit();
            assertEquals(1, broker.getDestination(queue).getDestinationStatistics().getEnqueues().getCount());
        } finally {
            connection.close();
        }
    }

    private static void assertRejected(MessageProducer producer, Message message) {
        try {
            producer.send(message);
            fail("The corrupt message should have been rejected");
        } catch (JMSException expected) {
            assertTrue("Unexpected error " + expected, String.valueOf(expected.getMessage()).contains("Rejected message"));
        }
    }

    private static ByteSequence deflate(byte[] data) throws IOException {
        ByteArrayOutputStream bytesOut = new ByteArrayOutputStream();
        DeflaterOutputStream out = new DeflaterOutputStream(bytesOut);
        out.write(data);
        out.close();
        return new ByteSequence(bytesOut.toByteArray());
    }
}
