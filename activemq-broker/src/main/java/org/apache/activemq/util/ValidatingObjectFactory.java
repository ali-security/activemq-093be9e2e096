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
import java.nio.file.InvalidPathException;
import java.nio.file.Paths;

/**
 * A {@link FactoryFinder.ObjectFactory} that validates every service path
 * before the wrapped object factory resolves it, so that the keys of every
 * {@link FactoryFinder} of the JVM (including the ones of activemq-client,
 * stomp, mqtt, web and jdbc) can not escape their service directory.
 *
 * For a path in a known ActiveMQ service directory (see
 * {@link FactoryFinderSupport#SERVICE_DIRECTORY_TYPES}) the key is the
 * remainder of the path after the longest matching directory. It is validated
 * with {@link FactoryFinderSupport#validateKey(String, String)} and must not be
 * empty or contain "..": no ActiveMQ service key ever does. The created
 * instance must be of the type required for that directory.
 *
 * For a path in any other directory the key boundary is unknown, so the path
 * must not contain backslashes nor empty, "." or ".." segments.
 *
 * The broker installs it from the static initializers of the classes that
 * look up services and again on every broker service lookup.
 *
 * @see <a href="https://www.cve.org/CVERecord?id=CVE-2026-33227">CVE-2026-33227</a>
 */
public final class ValidatingObjectFactory implements FactoryFinder.ObjectFactory {

    private static final String SERVICES_DIRECTORY = "META-INF/services/";

    private final FactoryFinder.ObjectFactory delegate;

    ValidatingObjectFactory(FactoryFinder.ObjectFactory delegate) {
        this.delegate = delegate;
    }

    /**
     * Wraps the current FactoryFinder object factory, unless it is already
     * validating. Safe to call any number of times from any thread.
     */
    public static synchronized void install() {
        FactoryFinder.ObjectFactory current = FactoryFinder.getObjectFactory();
        if (current != null && !(current instanceof ValidatingObjectFactory)) {
            FactoryFinder.setObjectFactory(new ValidatingObjectFactory(current));
        }
    }

    @Override
    public Object create(String path) throws IllegalAccessException, InstantiationException, IOException, ClassNotFoundException {
        String requiredType = validatePath(path);
        Object instance = delegate.create(path);
        if (instance != null) {
            validateClass(instance.getClass(), requiredType);
        }
        return instance;
    }

    /**
     * Validates that a service path (directory + key) does not escape its
     * service directory.
     *
     * @param path the full service path
     * @return the name of the type required for the service directory of the
     *         path, or null if the path is not in a known service directory
     * @throws InstantiationException if the path is not valid
     */
    public static String validatePath(String path) throws InstantiationException {
        if (path == null) {
            throw new InstantiationException("Provided key may not be null");
        }

        String directory = FactoryFinderSupport.findServiceDirectory(path);
        if (directory != null) {
            String key = path.substring(directory.length());
            FactoryFinderSupport.validateKey(directory, key);
            if (key.isEmpty()) {
                throw new InstantiationException("Provided key may not be empty");
            }
            if (".".equals(key) || key.contains("..")) {
                throw new InstantiationException("Provided key escapes the FactoryFinder configured directory");
            }
            return FactoryFinderSupport.SERVICE_DIRECTORY_TYPES.get(directory);
        }

        // a directory of a third party FactoryFinder: the key boundary is
        // unknown, so at least never walk out of the directory
        if (path.indexOf('\\') >= 0) {
            throw new InstantiationException("Provided key may not contain path separators");
        }
        for (String segment : path.split("/", -1)) {
            if (segment.isEmpty() || ".".equals(segment) || "..".equals(segment)) {
                throw new InstantiationException("Provided key escapes the FactoryFinder configured directory");
            }
        }
        if (path.startsWith(SERVICES_DIRECTORY)) {
            try {
                if (!Paths.get(path).normalize().startsWith(Paths.get(SERVICES_DIRECTORY))) {
                    throw new InstantiationException("Provided key escapes the FactoryFinder configured directory");
                }
            } catch (InvalidPathException e) {
                throw new InstantiationException("Provided key is not a valid path: " + e.getMessage());
            }
        }
        return null;
    }

    /**
     * Validates that a service class is of the required type.
     *
     * @param clazz the service class
     * @param requiredType the name of the required type, or null if any type is allowed
     * @throws InstantiationException if the class is not of the required type
     */
    public static void validateClass(Class<?> clazz, String requiredType) throws InstantiationException {
        if (clazz != null && requiredType != null && !FactoryFinderSupport.isAssignableTo(clazz, requiredType)) {
            throw new InstantiationException("Class " + clazz + " is not assignable to " + requiredType);
        }
    }
}
