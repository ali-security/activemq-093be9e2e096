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
package org.apache.activemq.network;

import static org.apache.activemq.ActiveMQSslConnectionFactoryTest.getKeyManager;
import static org.apache.activemq.ActiveMQSslConnectionFactoryTest.getTrustManager;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.io.IOException;
import java.lang.reflect.Field;

import javax.jms.Connection;
import javax.jms.MessageConsumer;
import javax.jms.MessageProducer;
import javax.jms.Session;
import javax.jms.TextMessage;
import javax.net.ssl.SSLSocket;

import org.apache.activemq.ActiveMQConnectionFactory;
import org.apache.activemq.broker.BrokerService;
import org.apache.activemq.broker.SslContext;
import org.apache.activemq.broker.TransportConnection;
import org.apache.activemq.broker.TransportConnector;
import org.apache.activemq.command.ActiveMQQueue;
import org.apache.activemq.transport.nio.BrokerNIOSSLTransport;
import org.apache.activemq.transport.nio.BrokerNIOSSLTransportServer;
import org.apache.activemq.transport.nio.NIOSSLTransport;
import org.apache.activemq.transport.tcp.SslTransport;
import org.apache.activemq.transport.tcp.TcpTransport;
import org.apache.activemq.util.NioSslTestUtil;
import org.apache.activemq.util.Wait;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * Network bridges over nio+ssl (CVE-2026-39304): the broker accepting the
 * bridge must use the broker NIO SSL transport, which processes the TLS
 * handshake updates the connecting broker sends, and the connecting broker
 * opens nio+ssl bridges with the blocking SSL socket transport, whose JSSE
 * socket processes handshake updates itself.
 */
public class NetworkBridgeNioSslTest {

    private BrokerService remote;
    private BrokerService local;
    private TransportConnector remoteConnector;
    private NetworkConnector networkConnector;

    @Before
    public void setUp() throws Exception {
        SslContext sslContext = new SslContext(getKeyManager(), getTrustManager(), null);

        remote = new BrokerService();
        remote.setBrokerName("R");
        remote.setSslContext(sslContext);
        remote.setUseJmx(false);
        remote.setPersistent(false);
        remoteConnector = remote.addConnector("nio+ssl://localhost:0");
        remote.start();
        remote.waitUntilStarted();

        local = new BrokerService();
        local.setBrokerName("L");
        local.setSslContext(sslContext);
        local.setUseJmx(false);
        local.setPersistent(false);
        networkConnector = local.addNetworkConnector("static:(nio+ssl://localhost:"
                + remoteConnector.getConnectUri().getPort()
                + "?socket.verifyHostName=false&socket.enabledProtocols=TLSv1.2)?useExponentialBackOff=false&initialReconnectDelay=10");
        local.start();
        local.waitUntilStarted();
    }

    @After
    public void tearDown() throws Exception {
        if (local != null) {
            local.stop();
            local.waitUntilStopped();
        }
        if (remote != null) {
            remote.stop();
            remote.waitUntilStopped();
        }
    }

    @Test(timeout = 60000)
    public void testSslHandshakeRenegotiationOverNetworkBridgeTlsv12() throws Exception {
        assertTrue("Bridge created", Wait.waitFor(new Wait.Condition() {
            @Override
            public boolean isSatisified() throws Exception {
                return !networkConnector.activeBridges().isEmpty()
                        && "R".equals(networkConnector.activeBridges().iterator().next().getRemoteBrokerName());
            }
        }, 20000, 10));

        DemandForwardingBridgeSupport bridge = (DemandForwardingBridgeSupport) networkConnector.activeBridges().iterator().next();

        // outbound nio+ssl bridges use the blocking SSL socket transport, not the NIO SSL transport
        SslTransport outbound = bridge.remoteBroker.narrow(SslTransport.class);
        assertNotNull("unexpected outbound transport " + bridge.remoteBroker, outbound);
        assertNull(bridge.remoteBroker.narrow(NIOSSLTransport.class));

        Field socketField = TcpTransport.class.getDeclaredField("socket");
        socketField.setAccessible(true);
        SSLSocket socket = (SSLSocket) socketField.get(outbound);
        assertEquals("TLSv1.2", socket.getSession().getProtocol());

        final String localPort = Integer.toString(socket.getLocalPort());
        assertTrue("bridge connection registered", Wait.waitFor(new Wait.Condition() {
            @Override
            public boolean isSatisified() throws Exception {
                for (TransportConnection connection : remoteConnector.getConnections()) {
                    if (connection.getRemoteAddress().contains(localPort)) {
                        return true;
                    }
                }
                return false;
            }
        }, 10000, 10));

        // trigger a bunch of TLSv1.2 renegotiations on the bridge connection
        for (int i = 0; i < 10; i++) {
            try {
                socket.startHandshake();
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }

        // give some time for the handshake updates
        Thread.sleep(100);

        // the remote broker must process the handshake updates and not get stuck
        NioSslTestUtil.checkHandshakeStatusAdvances(remoteConnector, socket);

        // the bridge must still forward messages from L to a consumer on R
        ActiveMQQueue queue = new ActiveMQQueue("CVE-2026-39304.bridge");
        Connection remoteConnection = new ActiveMQConnectionFactory("vm://R?create=false").createConnection();
        Connection localConnection = new ActiveMQConnectionFactory("vm://L?create=false").createConnection();
        try {
            remoteConnection.start();
            Session remoteSession = remoteConnection.createSession(false, Session.AUTO_ACKNOWLEDGE);
            MessageConsumer consumer = remoteSession.createConsumer(queue);

            final ActiveMQQueue demandQueue = queue;
            assertTrue("demand subscription forwarded to L", Wait.waitFor(new Wait.Condition() {
                @Override
                public boolean isSatisified() throws Exception {
                    org.apache.activemq.broker.region.Destination destination = local.getDestination(demandQueue);
                    return destination != null && destination.getConsumers().size() == 1;
                }
            }, 20000, 10));

            localConnection.start();
            Session localSession = localConnection.createSession(false, Session.AUTO_ACKNOWLEDGE);
            MessageProducer producer = localSession.createProducer(queue);
            producer.send(localSession.createTextMessage("hello"));

            javax.jms.Message received = consumer.receive(20000);
            assertNotNull("message not forwarded over the renegotiated bridge", received);
            assertEquals("hello", ((TextMessage) received).getText());
        } finally {
            localConnection.close();
            remoteConnection.close();
        }

        // the remote broker accepted the bridge with the broker NIO SSL transport
        assertTrue("unexpected server " + remoteConnector.getServer(),
                remoteConnector.getServer() instanceof BrokerNIOSSLTransportServer);
        for (TransportConnection connection : remoteConnector.getConnections()) {
            if (connection.getRemoteAddress().contains(localPort)) {
                NIOSSLTransport inbound = connection.getTransport().narrow(NIOSSLTransport.class);
                assertTrue("unexpected inbound transport " + inbound, inbound instanceof BrokerNIOSSLTransport);
            }
        }
    }
}
