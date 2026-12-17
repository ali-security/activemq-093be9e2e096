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
package org.apache.activemq.util;

import java.io.IOException;
import java.io.InputStream;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Properties;

/**
 * Validation of the keys used to look up service implementations in a
 * {@link FactoryFinder} (or {@link LogWriterFinder}) directory.
 *
 * The finders append the key to their configured directory, load the
 * properties file found there and instantiate the class it names. A key
 * containing path separators or relative ".." sections could therefore load
 * and instantiate a class named by any properties file on the classpath, so
 * keys are validated before they are used.
 *
 * @see <a href="https://www.cve.org/CVERecord?id=CVE-2026-33227">CVE-2026-33227</a>
 */
public final class FactoryFinderSupport {

    /**
     * The service directories the ActiveMQ FactoryFinders look up their keys
     * in, mapped to the fully qualified name of the type every implementation
     * found there must have. The types are referenced by name so that the
     * implementations of the other ActiveMQ modules (stomp, mqtt, web, jdbc)
     * can be checked without a dependency on those modules.
     */
    public static final Map<String, String> SERVICE_DIRECTORY_TYPES;

    static {
        Map<String, String> types = new LinkedHashMap<String, String>();
        types.put("META-INF/services/org/apache/activemq/broker/",
                "org.apache.activemq.broker.BrokerFactoryHandler");
        types.put("META-INF/services/org/apache/activemq/groups/",
                "org.apache.activemq.broker.region.group.MessageGroupMapFactory");
        types.put("META-INF/services/org/apache/activemq/store/jdbc/",
                "org.apache.activemq.store.jdbc.JDBCAdapter");
        types.put("META-INF/services/org/apache/activemq/store/jdbc/lock/",
                "org.apache.activemq.broker.Locker");
        types.put("META-INF/services/org/apache/activemq/transport/",
                "org.apache.activemq.transport.TransportFactory");
        types.put("META-INF/services/org/apache/activemq/transport/discoveryagent/",
                "org.apache.activemq.transport.discovery.DiscoveryAgentFactory");
        types.put("META-INF/services/org/apache/activemq/transport/frametranslator/",
                "org.apache.activemq.transport.stomp.FrameTranslator");
        types.put("META-INF/services/org/apache/activemq/transport/logwriters/",
                "org.apache.activemq.transport.LogWriter");
        types.put("META-INF/services/org/apache/activemq/transport/strategies/",
                "org.apache.activemq.transport.mqtt.strategy.MQTTSubscriptionStrategy");
        types.put("META-INF/services/org/apache/activemq/web/view/",
                "org.apache.activemq.web.view.MessageRenderer");
        types.put("META-INF/services/org/apache/activemq/wireformat/",
                "org.apache.activemq.wireformat.WireFormatFactory");
        SERVICE_DIRECTORY_TYPES = Collections.unmodifiableMap(types);

        // validate the FactoryFinder keys of the whole JVM as soon as the broker looks up a service
        ValidatingObjectFactory.install();
    }

    private FactoryFinderSupport() {
    }

    /**
     * Returns the longest known ActiveMQ service directory the given service
     * path (directory + key) starts with.
     *
     * @param path the full service path
     * @return the service directory, or null if the path is in none of them
     */
    public static String findServiceDirectory(final String path) {
        String directory = null;
        if (path != null) {
            for (String candidate : SERVICE_DIRECTORY_TYPES.keySet()) {
                if (path.startsWith(candidate) && (directory == null || candidate.length() > directory.length())) {
                    directory = candidate;
                }
            }
        }
        return directory;
    }

    /**
     * Checks, by name, whether the given class, one of its super classes or one
     * of the interfaces they implement is the given type.
     *
     * @param clazz the class to check
     * @param typeName the fully qualified name of the required type
     * @return true if the class is assignable to the type
     */
    public static boolean isAssignableTo(final Class<?> clazz, final String typeName) {
        for (Class<?> current = clazz; current != null; current = current.getSuperclass()) {
            if (current.getName().equals(typeName) || implementsInterface(current, typeName)) {
                return true;
            }
        }
        return false;
    }

    private static boolean implementsInterface(final Class<?> clazz, final String typeName) {
        for (Class<?> implemented : clazz.getInterfaces()) {
            if (implemented.getName().equals(typeName) || implementsInterface(implemented, typeName)) {
                return true;
            }
        }
        return false;
    }

    /**
     * Validates that the given key only selects a service file inside the
     * given directory.
     *
     * @param path the directory the finder searches for implementations
     * @param key the key that is appended to the directory
     * @throws InstantiationException if the key contains path separators or
     *         escapes the configured directory
     */
    public static void validateKey(final String path, final String key) throws InstantiationException {
        // Validate the key has no path separators
        if (containsPathSeparators(key)) {
            throw new InstantiationException("Provided key may not contain path separators");
        }

        // Normalize the base path with the given key. This
        // will resolve/remove any relative ".." sections of the path.
        // Example: "/dir1/dir2/dir3/../file" becomes "/dir1/dir2/file"
        final Path resolvedPath;
        try {
            resolvedPath = Paths.get(path).resolve(key).normalize();
        } catch (InvalidPathException e) {
            throw new InstantiationException("Provided key is not a valid path: " + e.getMessage());
        }

        // Validate the resolved path is still within the original defined
        // root path and throw an error of it is not.
        if (!resolvedPath.startsWith(path)) {
            throw new InstantiationException("Provided key escapes the FactoryFinder configured directory");
        }
    }

    /**
     * Validates the key and the type of the implementation it selects, then
     * creates the instance with the given finder. This is the broker-local
     * equivalent of a {@code FactoryFinder<T>(path, requiredType, null)}: the
     * class named by the service file is checked against the required type
     * before it is instantiated, and the created instance is checked again in
     * case the finder's object factory (e.g. the OSGi activator) resolved the
     * service from somewhere this class loader can not see.
     *
     * @param finder the finder that creates the instance
     * @param path the directory the finder searches for implementations
     * @param key the key that is appended to the directory
     * @param requiredType the type any implementation must have
     * @return a newly created instance of the required type
     */
    public static <T> T newInstance(final FactoryFinder finder, final String path, final String key,
            final Class<T> requiredType)
            throws IllegalAccessException, InstantiationException, IOException, ClassNotFoundException {
        // the object factory may have been replaced since this class was
        // initialized, make sure the lookup is validated again
        ValidatingObjectFactory.install();
        validateKey(path, key);
        validateType(path, key, requiredType);
        final Object instance = finder.newInstance(key);
        if (instance != null && !requiredType.isInstance(instance)) {
            throw new InstantiationException("Class " + instance.getClass() + " is not assignable to " + requiredType);
        }
        return requiredType.cast(instance);
    }

    /**
     * Validates, without initializing it, that the class named by the service
     * file {@code path + key} is assignable to the required type. A service
     * file or class this class loader can not find is left to the finder,
     * which reports the missing implementation itself.
     *
     * @param path the directory the finder searches for implementations
     * @param key the (already validated) key that is appended to the directory
     * @param requiredType the type any implementation must have
     * @throws InstantiationException if the named class is not assignable to
     *         the required type
     */
    public static void validateType(final String path, final String key, final Class<?> requiredType)
            throws InstantiationException, IOException {
        ClassLoader loader = Thread.currentThread().getContextClassLoader();
        Properties properties = loadProperties(loader, path + key);
        if (properties == null) {
            loader = FactoryFinder.class.getClassLoader();
            properties = loadProperties(loader, path + key);
        }
        if (properties == null) {
            return;
        }
        final String className = properties.getProperty("class");
        if (className == null) {
            throw new IOException("Expected property is missing: class");
        }
        final Class<?> clazz;
        try {
            clazz = Class.forName(className.trim(), false, loader);
        } catch (ClassNotFoundException | LinkageError e) {
            return;
        }
        if (!requiredType.isAssignableFrom(clazz)) {
            throw new InstantiationException("Class " + clazz + " is not assignable to " + requiredType);
        }
    }

    private static Properties loadProperties(final ClassLoader loader, final String resource) throws IOException {
        if (loader == null) {
            return null;
        }
        final InputStream in = loader.getResourceAsStream(resource);
        if (in == null) {
            return null;
        }
        try {
            final Properties properties = new Properties();
            properties.load(in);
            return properties;
        } finally {
            in.close();
        }
    }

    public static boolean containsPathSeparators(String str) {
        // Check for forward and backslash
        return str.contains("/") || str.contains("\\");
    }
}
