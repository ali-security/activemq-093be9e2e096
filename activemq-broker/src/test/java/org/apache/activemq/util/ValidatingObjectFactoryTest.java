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

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotSame;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.io.File;
import java.lang.reflect.Field;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CountDownLatch;

import org.apache.activemq.broker.BrokerFactory;
import org.apache.activemq.broker.BrokerFactoryHandler;
import org.apache.activemq.broker.BrokerRegistry;
import org.apache.activemq.broker.BrokerService;
import org.apache.activemq.broker.DefaultBrokerFactory;
import org.apache.activemq.broker.Locker;
import org.apache.activemq.broker.region.group.CachedMessageGroupMapFactory;
import org.apache.activemq.broker.region.group.GroupFactoryFinder;
import org.apache.activemq.broker.region.group.MessageGroupMapFactory;
import org.apache.activemq.openwire.OpenWireFormatFactory;
import org.apache.activemq.store.SharedFileLocker;
import org.apache.activemq.transport.LogWriter;
import org.apache.activemq.transport.TransportFactory;
import org.apache.activemq.transport.discovery.DiscoveryAgentFactory;
import org.apache.activemq.transport.discovery.simple.SimpleDiscoveryAgentFactory;
import org.apache.activemq.transport.logwriters.DefaultLogWriter;
import org.apache.activemq.transport.tcp.TcpTransportFactory;
import org.apache.activemq.util.FactoryFinderPathTraversalTest.TraversalTarget;
import org.apache.activemq.wireformat.WireFormatFactory;
import org.junit.After;
import org.junit.Before;
import org.junit.Test;

/**
 * Verifies the {@link ValidatingObjectFactory} the broker installs around the
 * FactoryFinder object factory, which validates the keys of every
 * FactoryFinder of the JVM, including the ones of the client, stomp, mqtt,
 * web and jdbc modules.
 */
public class ValidatingObjectFactoryTest {

    private static final String SERVICES_PATH = "META-INF/services/org/apache/activemq/";
    private static final String TRANSLATOR_PATH = SERVICES_PATH + "transport/frametranslator/";
    private static final String TRANSPORT_PATH = SERVICES_PATH + "transport/";
    private static final String GROUPS_PATH = SERVICES_PATH + "groups/";
    private static final String THIRD_PARTY_PATH = "META-INF/services/org/example/test/";
    private static final String TRAVERSAL_KEY = "../test/traversal-target";

    private FactoryFinder.ObjectFactory original;

    @Before
    public void setUp() {
        original = FactoryFinder.getObjectFactory();
    }

    @After
    public void tearDown() {
        FactoryFinder.setObjectFactory(original);
    }

    @Test
    public void testTraversalIsRejected() throws Exception {
        RecordingObjectFactory delegate = new RecordingObjectFactory();
        ValidatingObjectFactory factory = new ValidatingObjectFactory(delegate);
        String[] keys = {"../../broker/xbean", "..", ".", "a/../../b", "..\\..\\broker\\xbean", "a\\b", "/broker",
            "a//b", "", "x..y", "..x", "x..", "discoveryagent/../../broker/xbean"};
        for (String key : keys) {
            assertRejected(factory, TRANSLATOR_PATH + key);
            assertRejected(factory, TRANSPORT_PATH + key);
        }
        assertTrue(delegate.paths.isEmpty());
    }

    // The messages match the ones of FactoryFinderSupport.validateKey
    @Test
    public void testKnownDirectoryMessages() throws Exception {
        ValidatingObjectFactory factory = new ValidatingObjectFactory(new RecordingObjectFactory());
        assertRejected(factory, TRANSPORT_PATH + TRAVERSAL_KEY, "Provided key may not contain path separators");
        assertRejected(factory, TRANSPORT_PATH + "..\\test\\traversal-target", "Provided key may not contain path separators");
        assertRejected(factory, TRANSPORT_PATH + "..", "Provided key escapes the FactoryFinder configured directory");
        // ActiveMQ service keys never contain "..", even when it does not walk up
        assertRejected(factory, TRANSPORT_PATH + "x..y", "Provided key escapes the FactoryFinder configured directory");
        assertRejected(factory, TRANSPORT_PATH, "Provided key may not be empty");
    }

    // For a directory of a third party FactoryFinder the key boundary is unknown,
    // the path still may not walk out of its directory
    @Test
    public void testThirdPartyDirectoryTraversalIsRejected() throws Exception {
        RecordingObjectFactory delegate = new RecordingObjectFactory();
        ValidatingObjectFactory factory = new ValidatingObjectFactory(delegate);
        String[] paths = {"META-INF/services/org/example/../../apache/activemq/test/traversal-target",
            "META-INF/services/org/example/..", "META-INF/services/org/example/./x", "META-INF/services/org/example//x",
            "META-INF/services/org/example/", "META-INF/services/org/example/x\\..\\..\\y", "/META-INF/services/x",
            "../META-INF/services/x", ""};
        for (String path : paths) {
            assertRejected(factory, path);
        }
        assertTrue(delegate.paths.isEmpty());
    }

    @Test
    public void testValidPathIsDelegated() throws Exception {
        RecordingObjectFactory delegate = new RecordingObjectFactory();
        ValidatingObjectFactory factory = new ValidatingObjectFactory(delegate);
        // no required type for a third party directory
        assertSame(delegate, factory.create(THIRD_PARTY_PATH + "key"));
        assertEquals(1, delegate.paths.size());
        assertEquals(THIRD_PARTY_PATH + "key", delegate.paths.get(0));

        CachedMessageGroupMapFactory groupFactory = new CachedMessageGroupMapFactory();
        delegate.result = groupFactory;
        assertSame(groupFactory, factory.create(GROUPS_PATH + "cached"));
        assertEquals(GROUPS_PATH + "cached", delegate.paths.get(1));
    }

    // The created instance must be of the type of its service directory,
    // its super classes and interfaces are checked by name
    @Test
    public void testRequiredTypeIsChecked() throws Exception {
        RecordingObjectFactory delegate = new RecordingObjectFactory();
        ValidatingObjectFactory factory = new ValidatingObjectFactory(delegate);

        assertRejected(factory, TRANSLATOR_PATH + "jms-json", "Class " + RecordingObjectFactory.class
                + " is not assignable to org.apache.activemq.transport.stomp.FrameTranslator");
        delegate.result = new TcpTransportFactory();
        assertRejected(factory, GROUPS_PATH + "cached", "Class " + TcpTransportFactory.class
                + " is not assignable to " + MessageGroupMapFactory.class.getName());
        delegate.result = new TraversalTarget();
        assertRejected(factory, SERVICES_PATH + "broker/broker", "Class " + TraversalTarget.class
                + " is not assignable to " + BrokerFactoryHandler.class.getName());

        assertAccepted(factory, delegate, TRANSPORT_PATH + "tcp", new TcpTransportFactory());
        assertAccepted(factory, delegate, TRANSPORT_PATH + "discoveryagent/simple", new SimpleDiscoveryAgentFactory());
        assertAccepted(factory, delegate, TRANSPORT_PATH + "logwriters/default", new DefaultLogWriter());
        assertAccepted(factory, delegate, SERVICES_PATH + "wireformat/default", new OpenWireFormatFactory());
        assertAccepted(factory, delegate, SERVICES_PATH + "broker/broker", new DefaultBrokerFactory());
        // the interface is implemented by a super class
        assertAccepted(factory, delegate, SERVICES_PATH + "store/jdbc/lock/test", new SharedFileLocker());
    }

    @Test
    public void testServiceDirectoryTypes() {
        assertType(SERVICES_PATH + "broker/", BrokerFactoryHandler.class);
        assertType(GROUPS_PATH, MessageGroupMapFactory.class);
        assertType(TRANSPORT_PATH, TransportFactory.class);
        assertType(TRANSPORT_PATH + "discoveryagent/", DiscoveryAgentFactory.class);
        assertType(TRANSPORT_PATH + "logwriters/", LogWriter.class);
        assertType(SERVICES_PATH + "wireformat/", WireFormatFactory.class);
        assertType(SERVICES_PATH + "store/jdbc/lock/", Locker.class);

        // the longest known directory wins
        assertEquals(TRANSPORT_PATH, FactoryFinderSupport.findServiceDirectory(TRANSPORT_PATH + "tcp"));
        assertEquals(TRANSPORT_PATH + "discoveryagent/",
                FactoryFinderSupport.findServiceDirectory(TRANSPORT_PATH + "discoveryagent/multicast"));
        assertEquals(SERVICES_PATH + "store/jdbc/lock/",
                FactoryFinderSupport.findServiceDirectory(SERVICES_PATH + "store/jdbc/lock/x"));
        assertEquals(null, FactoryFinderSupport.findServiceDirectory(THIRD_PARTY_PATH + "x"));
    }

    @Test
    public void testInstallWrapsOnce() throws Exception {
        final RecordingObjectFactory delegate = new RecordingObjectFactory();
        FactoryFinder.setObjectFactory(delegate);

        // concurrent installs never wrap twice
        final CountDownLatch start = new CountDownLatch(1);
        List<Thread> threads = new ArrayList<Thread>();
        for (int i = 0; i < 8; i++) {
            Thread thread = new Thread() {
                @Override
                public void run() {
                    try {
                        start.await();
                    } catch (InterruptedException e) {
                        return;
                    }
                    ValidatingObjectFactory.install();
                }
            };
            thread.start();
            threads.add(thread);
        }
        start.countDown();
        for (Thread thread : threads) {
            thread.join(10000);
        }

        FactoryFinder.ObjectFactory installed = FactoryFinder.getObjectFactory();
        assertTrue(installed instanceof ValidatingObjectFactory);
        Field field = ValidatingObjectFactory.class.getDeclaredField("delegate");
        field.setAccessible(true);
        assertSame(delegate, field.get(installed));
        ValidatingObjectFactory.install();
        assertSame(installed, FactoryFinder.getObjectFactory());

        CachedMessageGroupMapFactory groupFactory = new CachedMessageGroupMapFactory();
        delegate.result = groupFactory;
        assertSame(groupFactory, new FactoryFinder(GROUPS_PATH).newInstance("cached"));
        assertEquals(1, delegate.paths.size());
    }

    // A JVM that loads FactoryFinder through the broker classes without ever
    // starting a BrokerService: every broker lookup installs the validation
    // again, even when the object factory was replaced by a plain one
    @Test
    public void testBrokerLookupInstallsValidatorWithoutBrokerStart() throws Exception {
        final int brokers = BrokerRegistry.getInstance().getBrokers().size();
        final int instances = TraversalTarget.INSTANCES.get();

        // the plain object factory follows the traversal
        FactoryFinder.setObjectFactory(new FactoryFinder.StandaloneObjectFactory());
        assertTrue(new FactoryFinder(TRANSPORT_PATH).newInstance(TRAVERSAL_KEY) instanceof TraversalTarget);
        assertEquals(instances + 1, TraversalTarget.INSTANCES.get());

        assertTrue(GroupFactoryFinder.createMessageGroupMapFactory("cached") instanceof CachedMessageGroupMapFactory);
        assertTrue(FactoryFinder.getObjectFactory() instanceof ValidatingObjectFactory);
        assertTraversalRejected();

        FactoryFinder.setObjectFactory(new FactoryFinder.StandaloneObjectFactory());
        assertTrue(BrokerFactory.createBrokerFactoryHandler("broker") instanceof DefaultBrokerFactory);
        assertTrue(FactoryFinder.getObjectFactory() instanceof ValidatingObjectFactory);
        assertTraversalRejected();

        assertEquals(instances + 1, TraversalTarget.INSTANCES.get());
        assertEquals(brokers, BrokerRegistry.getInstance().getBrokers().size());
    }

    // Initializing (not starting) a broker class that looks up services installs
    // the validation. Each class is initialized in a fresh class loader, so the
    // static initializers run regardless of what this JVM already initialized.
    @Test
    public void testBrokerClassInitializationInstallsValidator() throws Exception {
        String[] brokerClasses = {
            "org.apache.activemq.broker.BrokerFactory",
            "org.apache.activemq.broker.region.group.GroupFactoryFinder",
            "org.apache.activemq.transport.auto.AutoTcpTransportServer",
            "org.apache.activemq.transport.TransportFactorySupport",
            "org.apache.activemq.transport.vm.VMTransportFactory",
            "org.apache.activemq.broker.TransportConnector",
            "org.apache.activemq.network.DiscoveryNetworkConnector",
            "org.apache.activemq.proxy.ProxyConnector",
            "org.apache.activemq.broker.BrokerService",
            "org.apache.activemq.util.FactoryFinderSupport",
            "org.apache.activemq.util.osgi.Activator"
        };
        URL[] classPath = testClassPath();
        ClassLoader contextClassLoader = Thread.currentThread().getContextClassLoader();
        for (String brokerClass : brokerClasses) {
            URLClassLoader loader = new URLClassLoader(classPath, null);
            Thread.currentThread().setContextClassLoader(loader);
            try {
                Class<?> finderClass = Class.forName(FactoryFinder.class.getName(), true, loader);
                assertNotSame(FactoryFinder.class, finderClass);
                Method getObjectFactory = finderClass.getMethod("getObjectFactory");
                Method newInstance = finderClass.getMethod("newInstance", String.class);

                // only the client is loaded: the traversal is followed
                assertFalse(brokerClass, isValidating(getObjectFactory.invoke(null)));
                Object escaped = newInstance.invoke(finderClass.getConstructor(String.class).newInstance(TRANSPORT_PATH),
                        TRAVERSAL_KEY);
                assertEquals(brokerClass, TraversalTarget.class.getName(), escaped.getClass().getName());

                Class.forName(brokerClass, true, loader);

                assertTrue(brokerClass, isValidating(getObjectFactory.invoke(null)));
                try {
                    newInstance.invoke(finderClass.getConstructor(String.class).newInstance(TRANSPORT_PATH),
                            TRAVERSAL_KEY);
                    fail("Expected InstantiationException after initializing " + brokerClass);
                } catch (InvocationTargetException e) {
                    assertTrue(brokerClass + ": " + e.getCause(), e.getCause() instanceof InstantiationException);
                }
            } finally {
                Thread.currentThread().setContextClassLoader(contextClassLoader);
                loader.close();
            }
        }
    }

    @Test
    public void testBrokerStartBlocksFinderTraversal() throws Exception {
        FactoryFinder.setObjectFactory(original);
        BrokerService broker = new BrokerService();
        broker.setPersistent(false);
        broker.setUseJmx(false);
        broker.setAdvisorySupport(false);
        try {
            broker.start();
            assertTrue(FactoryFinder.getObjectFactory() instanceof ValidatingObjectFactory);
            try {
                new FactoryFinder(TRANSLATOR_PATH).newInstance("../../broker/xbean");
                fail("Expected InstantiationException");
            } catch (InstantiationException expected) {
            }
            try {
                new FactoryFinder("META-INF/services/org/apache/activemq/web/view/").newInstance("..\\..\\broker\\xbean");
                fail("Expected InstantiationException");
            } catch (InstantiationException expected) {
            }
        } finally {
            broker.stop();
            broker.waitUntilStopped();
        }
    }

    private static void assertTraversalRejected() throws Exception {
        try {
            new FactoryFinder(TRANSLATOR_PATH).newInstance("../../broker/xbean");
            fail("Expected InstantiationException");
        } catch (InstantiationException expected) {
        }
        try {
            new FactoryFinder(TRANSPORT_PATH).newInstance(TRAVERSAL_KEY);
            fail("Expected InstantiationException");
        } catch (InstantiationException expected) {
        }
    }

    private static void assertRejected(ValidatingObjectFactory factory, String path) throws Exception {
        try {
            factory.create(path);
            fail("Expected InstantiationException for path " + path);
        } catch (InstantiationException expected) {
        }
    }

    private static void assertRejected(ValidatingObjectFactory factory, String path, String message) throws Exception {
        try {
            factory.create(path);
            fail("Expected InstantiationException for path " + path);
        } catch (InstantiationException expected) {
            assertEquals(message, expected.getMessage());
        }
    }

    private static void assertAccepted(ValidatingObjectFactory factory, RecordingObjectFactory delegate, String path,
            Object instance) throws Exception {
        delegate.result = instance;
        assertSame(instance, factory.create(path));
    }

    private static void assertType(String directory, Class<?> type) {
        assertEquals(directory, type.getName(), FactoryFinderSupport.SERVICE_DIRECTORY_TYPES.get(directory));
    }

    private static boolean isValidating(Object factory) {
        return factory != null && ValidatingObjectFactory.class.getName().equals(factory.getClass().getName());
    }

    // The class path of this test, for class loaders that do not share the
    // classes (and static state) loaded by this test
    private static URL[] testClassPath() throws Exception {
        Set<URL> urls = new LinkedHashSet<URL>();
        ClassLoader loader = ValidatingObjectFactoryTest.class.getClassLoader();
        if (loader instanceof URLClassLoader) {
            urls.addAll(Arrays.asList(((URLClassLoader) loader).getURLs()));
        }
        for (String property : new String[] {"surefire.test.class.path", "java.class.path"}) {
            String classPath = System.getProperty(property);
            if (classPath != null) {
                for (String entry : classPath.split(File.pathSeparator)) {
                    if (!entry.isEmpty()) {
                        urls.add(new File(entry).toURI().toURL());
                    }
                }
            }
        }
        return urls.toArray(new URL[urls.size()]);
    }

    private static class RecordingObjectFactory implements FactoryFinder.ObjectFactory {

        final List<String> paths = new ArrayList<String>();
        Object result = this;

        @Override
        public Object create(String path) {
            paths.add(path);
            return result;
        }
    }
}
