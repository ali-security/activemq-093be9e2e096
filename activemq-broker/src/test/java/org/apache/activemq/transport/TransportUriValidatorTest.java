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
package org.apache.activemq.transport;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.IOException;
import java.net.URI;
import java.util.HashMap;
import java.util.Map;

import org.apache.activemq.broker.BrokerService;
import org.apache.activemq.broker.TransportConnector;
import org.apache.activemq.broker.jmx.BrokerView;
import org.apache.activemq.network.DiscoveryNetworkConnector;
import org.apache.activemq.network.MulticastNetworkConnector;
import org.apache.activemq.network.NetworkBridgeFactory;
import org.apache.activemq.openwire.OpenWireFormatFactory;
import org.apache.activemq.proxy.ProxyConnector;
import org.apache.activemq.transport.vm.VMTransportFactory;
import org.apache.activemq.util.FactoryFinderPathTraversalTest.TraversalTarget;
import org.apache.activemq.wireformat.WireFormatFactory;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * Verifies that the broker validates the transport scheme, the wireFormat
 * option and the discovery agent scheme of every URI it hands to the
 * activemq-client factories (CVE-2026-33227).
 *
 * META-INF/services/org/apache/activemq/test/traversal-target is a test
 * resource outside of every service directory naming {@link TraversalTarget},
 * so "../test/traversal-target" would instantiate it if it reached the client
 * FactoryFinder.
 */
public class TransportUriValidatorTest {

    private static final String TRAVERSAL = "../test/traversal-target";
    private static final String SEPARATORS_MESSAGE = "Provided key may not contain path separators";
    private static final String ESCAPES_MESSAGE = "Provided key escapes the FactoryFinder configured directory";

    private BrokerService brokerService;
    private int instances;

    @Before
    public void setUp() throws Exception {
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        if (loader == null) {
            loader = getClass().getClassLoader();
        }
        assertNotNull("traversal target must be reachable from the wireformat directory",
                loader.getResource(TransportUriValidator.WIREFORMAT_FACTORY_PATH + TRAVERSAL));
        brokerService = new BrokerService();
        brokerService.setPersistent(false);
        brokerService.setUseJmx(false);
        brokerService.setAdvisorySupport(false);
        instances = TraversalTarget.INSTANCES.get();
    }

    @After
    public void tearDown() throws Exception {
        assertEquals("traversal target must never be instantiated", instances, TraversalTarget.INSTANCES.get());
        if (brokerService != null) {
            brokerService.stop();
            brokerService.waitUntilStopped();
        }
    }

    @Test
    public void testValidUrisAccepted() throws Exception {
        TransportUriValidator.validateTransportUri(new URI("tcp://localhost:61616"));
        TransportUriValidator.validateTransportUri(new URI("nio+ssl://localhost:61616?wireFormat=default"));
        TransportUriValidator.validateTransportUri(new URI("failover:(tcp://localhost:61616,tcp://localhost:61617)?randomize=false"));
        TransportUriValidator.validateTransportUri(new URI("failover:tcp://localhost:61616"));
        TransportUriValidator.validateTransportUri(new URI("discovery:(multicast://default)?initialReconnectDelay=100"));
        TransportUriValidator.validateTransportUri(new URI("vm://localhost?create=false"));
        TransportUriValidator.validateDiscoveryUri(new URI("static:(tcp://localhost:61616)"));
        TransportUriValidator.validateDiscoveryUri(new URI("static:tcp://localhost:61616"));
        TransportUriValidator.validateDiscoveryUri(new URI("multicast://default?group=test"));
        TransportUriValidator.validateDiscoveryUri(new URI("masterslave:(tcp://localhost:61616,tcp://localhost:61617)"));
        TransportUriValidator.validateWireFormat("default");
        TransportUriValidator.validateWireFormat(null);
    }

    @Test
    public void testWireFormatTraversalRejected() throws Exception {
        assertRejected(SEPARATORS_MESSAGE, "tcp://localhost:61616?wireFormat=" + TRAVERSAL, false);
        assertRejected(ESCAPES_MESSAGE, "tcp://localhost:61616?wireFormat=..", false);
        assertRejected(SEPARATORS_MESSAGE, "tcp://localhost:61616?wireFormat=..%5C..%5Ctest%5Ctraversal-target", false);
        // nested inside of composite transports and discovery agents
        assertRejected(SEPARATORS_MESSAGE, "failover:(tcp://localhost:61616?wireFormat=" + TRAVERSAL + ")", false);
        assertRejected(SEPARATORS_MESSAGE, "failover:(tcp://localhost:61616)?wireFormat=" + TRAVERSAL, false);
        assertRejected(SEPARATORS_MESSAGE, "failover:tcp://localhost:61616?wireFormat=" + TRAVERSAL, false);
        assertRejected(SEPARATORS_MESSAGE, "static:(tcp://localhost:61616?wireFormat=" + TRAVERSAL + ")", true);
        assertRejected(SEPARATORS_MESSAGE, "static:(failover:(tcp://localhost:61616?wireFormat=" + TRAVERSAL + "))", true);
    }

    @Test
    public void testRequiredTypeChecked() throws Exception {
        assertTypeRejected("test-not-a-factory://localhost:61616", false);
        assertTypeRejected("tcp://localhost:61616?wireFormat=test-not-a-wireformat", false);
        assertTypeRejected("test-not-an-agent://default", true);
        assertTypeRejected("discovery:(test-not-an-agent://default)", false);
        assertTypeRejected("static:(test-not-a-factory://localhost:61616)", true);
    }

    @Test
    public void testBrokerServiceAddConnector() throws Exception {
        try {
            brokerService.addConnector("tcp://localhost:0?wireFormat=" + TRAVERSAL);
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
        try {
            TransportFactorySupport.bind(brokerService, new URI("tcp://localhost:0?wireFormat=" + TRAVERSAL));
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
        assertTrue(brokerService.getTransportConnectors().isEmpty());
    }

    @Test
    public void testTransportConnectorBindAndDiscovery() throws Exception {
        TransportConnector connector = new TransportConnector();
        connector.setBrokerService(brokerService);
        connector.setUri(new URI("tcp://localhost:0?wireFormat=" + TRAVERSAL));
        try {
            connector.getServer();
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }

        connector = new TransportConnector();
        connector.setBrokerService(brokerService);
        connector.setDiscoveryUri(new URI("static:(tcp://localhost:61616?wireFormat=" + TRAVERSAL + ")"));
        try {
            connector.getDiscoveryAgent();
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
    }

    @Test
    public void testNetworkConnectors() throws Exception {
        try {
            brokerService.addNetworkConnector("static:(tcp://localhost:61616?wireFormat=" + TRAVERSAL + ")");
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
        try {
            new DiscoveryNetworkConnector(new URI("static:(tcp://localhost:61616?wireFormat=" + TRAVERSAL + ")"));
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
        assertTrue(brokerService.getNetworkConnectors().isEmpty());

        MulticastNetworkConnector multicast = new MulticastNetworkConnector();
        multicast.setBrokerService(brokerService);
        multicast.setRemoteURI(new URI("tcp://localhost:61616?wireFormat=" + TRAVERSAL));
        try {
            multicast.start();
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }

        try {
            NetworkBridgeFactory.createLocalAsyncTransport(new URI("vm://localhost?wireFormat=" + TRAVERSAL));
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
    }

    @Test
    public void testProxyConnector() throws Exception {
        ProxyConnector proxy = new ProxyConnector();
        proxy.setBind(new URI("tcp://localhost:0?wireFormat=" + TRAVERSAL));
        proxy.setRemote(new URI("tcp://localhost:61616"));
        try {
            proxy.getServer();
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
        try {
            brokerService.addProxyConnector(new URI("tcp://localhost:0?wireFormat=" + TRAVERSAL));
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
    }

    @Test
    public void testBrokerViewAddConnectors() throws Exception {
        BrokerView view = new BrokerView(brokerService, null);
        try {
            view.addConnector("tcp://localhost:0?wireFormat=" + TRAVERSAL);
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
        try {
            view.addNetworkConnector("static:(tcp://localhost:61616?wireFormat=" + TRAVERSAL + ")");
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
        assertTrue(brokerService.getTransportConnectors().isEmpty());
        assertTrue(brokerService.getNetworkConnectors().isEmpty());
    }

    @Test
    public void testVmTransportWireFormat() throws Exception {
        ExposedVMTransportFactory factory = new ExposedVMTransportFactory();
        Map<String, String> options = new HashMap<String, String>();
        options.put("wireFormat", TRAVERSAL);
        try {
            factory.wireFormatFactory(options);
            fail("should have failed");
        } catch (IOException e) {
            assertMessage(e, SEPARATORS_MESSAGE);
        }
        options.put("wireFormat", "default");
        assertTrue(factory.wireFormatFactory(options) instanceof OpenWireFormatFactory);
    }

    private static void assertRejected(String message, String uri, boolean discovery) throws Exception {
        try {
            if (discovery) {
                TransportUriValidator.validateDiscoveryUri(new URI(uri));
            } else {
                TransportUriValidator.validateTransportUri(new URI(uri));
            }
            fail("should have failed: " + uri);
        } catch (IOException e) {
            assertMessage(e, message);
        }
    }

    private static void assertTypeRejected(String uri, boolean discovery) throws Exception {
        try {
            if (discovery) {
                TransportUriValidator.validateDiscoveryUri(new URI(uri));
            } else {
                TransportUriValidator.validateTransportUri(new URI(uri));
            }
            fail("should have failed: " + uri);
        } catch (IOException e) {
            assertTrue(e.getMessage(), e.getMessage().contains(TraversalTarget.class.getName()));
            assertTrue(e.getMessage(), e.getMessage().contains("is not assignable to"));
        }
    }

    private static void assertMessage(Throwable e, String message) {
        Throwable t = e;
        while (t != null) {
            if (t.getMessage() != null && t.getMessage().contains(message)) {
                return;
            }
            t = t.getCause();
        }
        fail("expected '" + message + "' in " + e);
    }

    private static class ExposedVMTransportFactory extends VMTransportFactory {
        WireFormatFactory wireFormatFactory(Map<String, String> options) throws IOException {
            return createWireFormatFactory(options);
        }
    }
}
