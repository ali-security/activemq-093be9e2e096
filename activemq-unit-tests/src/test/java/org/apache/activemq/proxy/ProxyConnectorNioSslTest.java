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
package org.apache.activemq.proxy;

import java.io.IOException;
import java.lang.reflect.Field;
import java.net.URI;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.List;

import javax.jms.DeliveryMode;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLSocket;

import junit.framework.Test;

import org.apache.activemq.broker.BrokerService;
import org.apache.activemq.broker.BrokerTestSupport;
import org.apache.activemq.broker.StubConnection;
import org.apache.activemq.broker.TransportConnector;
import org.apache.activemq.command.ActiveMQDestination;
import org.apache.activemq.command.ConnectionInfo;
import org.apache.activemq.command.ConsumerInfo;
import org.apache.activemq.command.Message;
import org.apache.activemq.command.ProducerInfo;
import org.apache.activemq.command.SessionInfo;
import org.apache.activemq.transport.Transport;
import org.apache.activemq.transport.TransportFactory;
import org.apache.activemq.transport.nio.BrokerNIOSSLTransport;
import org.apache.activemq.transport.nio.BrokerNIOSSLTransportServer;
import org.apache.activemq.transport.nio.NIOSSLTransport;
import org.apache.activemq.transport.tcp.TcpTransport;
import org.apache.activemq.util.Wait;

/**
 * A proxy connector bound on nio+ssl must accept connections with the broker
 * NIO SSL transport, so TLS handshake updates sent by clients are processed
 * instead of stalling the proxied connection (CVE-2026-39304).
 */
public class ProxyConnectorNioSslTest extends BrokerTestSupport {

    public static final String KEYSTORE_TYPE = "jks";
    public static final String PASSWORD = "password";
    public static final String SERVER_KEYSTORE = "src/test/resources/server.keystore";
    public static final String TRUST_KEYSTORE = "src/test/resources/client.keystore";

    private final ArrayList<StubConnection> connections = new ArrayList<StubConnection>();
    private ProxyConnector proxyConnector;

    public static Test suite() {
        return suite(ProxyConnectorNioSslTest.class);
    }

    public static void main(String[] args) {
        junit.textui.TestRunner.run(suite());
    }

    @Override
    protected void setUp() throws Exception {
        System.setProperty("javax.net.ssl.trustStore", TRUST_KEYSTORE);
        System.setProperty("javax.net.ssl.trustStorePassword", PASSWORD);
        System.setProperty("javax.net.ssl.trustStoreType", KEYSTORE_TYPE);
        System.setProperty("javax.net.ssl.keyStore", SERVER_KEYSTORE);
        System.setProperty("javax.net.ssl.keyStoreType", KEYSTORE_TYPE);
        System.setProperty("javax.net.ssl.keyStorePassword", PASSWORD);
        super.setUp();
    }

    @Override
    protected BrokerService createBroker() throws Exception {
        BrokerService service = new BrokerService();
        service.setBrokerName("broker1");
        service.setPersistent(false);
        service.setUseJmx(false);

        TransportConnector connector = service.addConnector("tcp://localhost:0");
        proxyConnector = new ProxyConnector();
        proxyConnector.setName("proxy");
        proxyConnector.setBind(new URI("nio+ssl://localhost:0"));
        proxyConnector.setRemote(connector.getServer().getConnectURI());
        service.addProxyConnector(proxyConnector);

        return service;
    }

    @Override
    protected void tearDown() throws Exception {
        for (Iterator<StubConnection> iter = connections.iterator(); iter.hasNext();) {
            try {
                iter.next().stop();
            } catch (Exception ex) {
            }
            iter.remove();
        }
        super.tearDown();
    }

    public void testProxyNioSslUsesBrokerTransportServer() throws Exception {
        assertTrue("unexpected server " + proxyConnector.getServer(),
                proxyConnector.getServer() instanceof BrokerNIOSSLTransportServer);
    }

    public void testSslHandshakeRenegotiationTlsv12() throws Exception {
        int proxyPort = proxyConnector.getServer().getConnectURI().getPort();
        Transport transport = TransportFactory.connect(
                new URI("ssl://localhost:" + proxyPort + "?socket.enabledProtocols=TLSv1.2"));
        StubConnection connection = new StubConnection(transport);
        connections.add(connection);

        // Start a producer through the proxy
        ConnectionInfo connectionInfo = createConnectionInfo();
        SessionInfo sessionInfo = createSessionInfo(connectionInfo);
        ProducerInfo producerInfo = createProducerInfo(sessionInfo);
        connection.send(connectionInfo);
        connection.send(sessionInfo);
        connection.send(producerInfo);

        ActiveMQDestination destination = createDestinationInfo(connection, connectionInfo, ActiveMQDestination.QUEUE_TYPE);

        TcpTransport tcpTransport = connection.getTransport().narrow(TcpTransport.class);
        Field socketField = TcpTransport.class.getDeclaredField("socket");
        socketField.setAccessible(true);
        SSLSocket socket = (SSLSocket) socketField.get(tcpTransport);
        assertEquals("TLSv1.2", socket.getSession().getProtocol());

        final NIOSSLTransport proxyTransport = findProxyTransport(socket.getLocalPort());
        assertNotNull(proxyTransport);

        // trigger a bunch of TLSv1.2 renegotiations
        for (int i = 0; i < 10; i++) {
            try {
                socket.startHandshake();
            } catch (IOException e) {
                throw new RuntimeException(e);
            }
        }

        // give some time for the handshake updates
        Thread.sleep(100);

        // the proxy side must process the handshake updates and not get stuck
        final Field statusField = NIOSSLTransport.class.getDeclaredField("handshakeStatus");
        statusField.setAccessible(true);
        assertTrue("proxy transport stuck in handshake", Wait.waitFor(new Wait.Condition() {
            @Override
            public boolean isSatisified() throws Exception {
                HandshakeStatus status = (HandshakeStatus) statusField.get(proxyTransport);
                return status != HandshakeStatus.NEED_WRAP && status != HandshakeStatus.NEED_TASK;
            }
        }, 10000, 10));

        // Send a message to the broker through the proxy.
        connection.send(createMessage(producerInfo, destination, DeliveryMode.NON_PERSISTENT));

        // Start the consumer
        ConsumerInfo consumerInfo = createConsumerInfo(sessionInfo, destination);
        connection.send(consumerInfo);

        // Make sure the message was delivered through the proxy.
        Message m = receiveMessage(connection);
        assertNotNull(m);

        // the proxy accepted the client with the broker NIO SSL transport
        assertTrue("unexpected proxy transport " + proxyTransport, proxyTransport instanceof BrokerNIOSSLTransport);
    }

    private NIOSSLTransport findProxyTransport(final int localPort) throws Exception {
        Field connectionsField = ProxyConnector.class.getDeclaredField("connections");
        connectionsField.setAccessible(true);
        @SuppressWarnings("unchecked")
        final List<ProxyConnection> proxyConnections = (List<ProxyConnection>) connectionsField.get(proxyConnector);
        final String port = Integer.toString(localPort);

        assertTrue("proxy connection not established", Wait.waitFor(new Wait.Condition() {
            @Override
            public boolean isSatisified() throws Exception {
                for (ProxyConnection proxyConnection : proxyConnections) {
                    if (proxyConnection.localTransport.getRemoteAddress().contains(port)) {
                        return true;
                    }
                }
                return false;
            }
        }, 10000, 10));

        for (ProxyConnection proxyConnection : proxyConnections) {
            if (proxyConnection.localTransport.getRemoteAddress().contains(port)) {
                return proxyConnection.localTransport.narrow(NIOSSLTransport.class);
            }
        }
        return null;
    }
}
