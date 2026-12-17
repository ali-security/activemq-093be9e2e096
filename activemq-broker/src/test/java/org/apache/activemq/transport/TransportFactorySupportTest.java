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
package org.apache.activemq.transport;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import java.net.URI;

import org.apache.activemq.broker.BrokerService;
import org.apache.activemq.broker.TransportConnector;
import org.apache.activemq.proxy.ProxyConnector;
import org.apache.activemq.transport.auto.nio.AutoNioSslTransportFactory;
import org.apache.activemq.transport.nio.BrokerNIOSSLTransportFactory;
import org.apache.activemq.transport.nio.BrokerNIOSSLTransportServer;
import org.apache.activemq.transport.nio.NIOSSLTransportServer;
import org.apache.activemq.transport.nio.NIOTransportFactory;
import org.apache.activemq.transport.tcp.SslTransportFactory;
import org.apache.activemq.transport.tcp.TcpTransportFactory;
import org.junit.Test;

/**
 * Verifies the broker binds nio+ssl locations with the broker NIO SSL
 * transport, which processes TLS handshake updates sent by clients.
 */
public class TransportFactorySupportTest {

    @Test
    public void testFindTransportFactoryReplacesNioSsl() throws Exception {
        assertEquals(BrokerNIOSSLTransportFactory.class,
                TransportFactorySupport.findTransportFactory(new URI("nio+ssl://localhost:0")).getClass());
    }

    @Test
    public void testFindTransportFactoryKeepsOtherFactories() throws Exception {
        assertEquals(TcpTransportFactory.class,
                TransportFactorySupport.findTransportFactory(new URI("tcp://localhost:0")).getClass());
        assertEquals(SslTransportFactory.class,
                TransportFactorySupport.findTransportFactory(new URI("ssl://localhost:0")).getClass());
        assertEquals(NIOTransportFactory.class,
                TransportFactorySupport.findTransportFactory(new URI("nio://localhost:0")).getClass());
        assertEquals(AutoNioSslTransportFactory.class,
                TransportFactorySupport.findTransportFactory(new URI("auto+nio+ssl://localhost:0")).getClass());
    }

    @Test
    public void testBindNioSslCreatesBrokerTransportServer() throws Exception {
        TransportServer server = TransportFactorySupport.bind(null, new URI("nio+ssl://localhost:0"));
        try {
            assertTrue("unexpected server " + server, server instanceof BrokerNIOSSLTransportServer);
        } finally {
            server.stop();
        }
    }

    @Test
    public void testBindNioSslKeepsServerOptions() throws Exception {
        TransportServer server = TransportFactorySupport.bind(null,
                new URI("nio+ssl://localhost:0?needClientAuth=true&wantClientAuth=true"));
        try {
            assertTrue("unexpected server " + server, server instanceof BrokerNIOSSLTransportServer);
            NIOSSLTransportServer sslServer = (NIOSSLTransportServer) server;
            assertTrue(sslServer.isNeedClientAuth());
            assertTrue(sslServer.isWantClientAuth());
            assertTrue(sslServer.isSslServer());
        } finally {
            server.stop();
        }
    }

    @Test
    public void testBrokerConnectorNioSslUsesBrokerTransportServer() throws Exception {
        BrokerService brokerService = new BrokerService();
        brokerService.setPersistent(false);
        brokerService.setUseJmx(false);
        TransportConnector connector = brokerService.addConnector("nio+ssl://localhost:0");
        try {
            assertTrue("unexpected server " + connector.getServer(),
                    connector.getServer() instanceof BrokerNIOSSLTransportServer);
        } finally {
            connector.getServer().stop();
        }
    }

    @Test
    public void testBindTcpDoesNotUseBrokerNioSslTransportServer() throws Exception {
        TransportServer server = TransportFactorySupport.bind(null, new URI("tcp://localhost:0"));
        try {
            assertFalse("unexpected server " + server, server instanceof BrokerNIOSSLTransportServer);
        } finally {
            server.stop();
        }
    }

    @Test
    public void testProxyConnectorNioSslUsesBrokerTransportServer() throws Exception {
        ProxyConnector proxyConnector = new ProxyConnector();
        proxyConnector.setBind(new URI("nio+ssl://localhost:0"));
        TransportServer server = proxyConnector.getServer();
        try {
            assertTrue("unexpected server " + server, server instanceof BrokerNIOSSLTransportServer);
        } finally {
            server.stop();
        }
    }
}
