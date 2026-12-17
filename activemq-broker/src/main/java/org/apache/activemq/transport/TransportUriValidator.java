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

import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.Map;

import org.apache.activemq.transport.discovery.DiscoveryAgentFactory;
import org.apache.activemq.util.FactoryFinderSupport;
import org.apache.activemq.util.URISupport;
import org.apache.activemq.wireformat.WireFormatFactory;

/**
 * Validates the service keys contained in a URI before the broker hands the
 * URI to the activemq-client {@link TransportFactory}, {@link WireFormatFactory}
 * or {@link DiscoveryAgentFactory}.
 *
 * Those factories append the URI scheme, the <code>wireFormat</code> option and
 * the discovery agent scheme to a META-INF/services directory and instantiate
 * the class named by the properties file found there. This class checks each
 * key with {@link FactoryFinderSupport#validateKey(String, String)} and checks
 * that the class named by the selected service file is of the required type,
 * before any of the client lookups runs.
 *
 * @see <a href="https://www.cve.org/CVERecord?id=CVE-2026-33227">CVE-2026-33227</a>
 */
public final class TransportUriValidator {

    public static final String TRANSPORT_FACTORY_PATH = "META-INF/services/org/apache/activemq/transport/";
    public static final String WIREFORMAT_FACTORY_PATH = "META-INF/services/org/apache/activemq/wireformat/";
    public static final String DISCOVERY_AGENT_FACTORY_PATH = "META-INF/services/org/apache/activemq/transport/discoveryagent/";

    private static final String WIREFORMAT_OPTION = "wireFormat";
    private static final String DISCOVERY_SCHEME = "discovery";
    private static final int MAX_DEPTH = 10;

    private TransportUriValidator() {
    }

    /**
     * Validates a transport URI (as passed to TransportFactory bind/connect):
     * the scheme, the wireFormat option and every nested component URI.
     */
    public static void validateTransportUri(URI uri) throws IOException {
        validate(uri, false, 0);
    }

    /**
     * Validates a discovery URI (as passed to DiscoveryAgentFactory): the
     * discovery agent scheme and every nested transport URI.
     */
    public static void validateDiscoveryUri(URI uri) throws IOException {
        validate(uri, true, 0);
    }

    /**
     * Validates a wireFormat key as used by TransportFactory.createWireFormatFactory.
     */
    public static void validateWireFormat(String wireFormat) throws IOException {
        if (wireFormat != null) {
            validateService(WIREFORMAT_FACTORY_PATH, wireFormat, WireFormatFactory.class);
        }
    }

    private static void validate(URI uri, boolean discovery, int depth) throws IOException {
        if (uri == null) {
            return;
        }
        if (depth > MAX_DEPTH) {
            throw new IOException("Invalid URI, nested too deeply: " + uri);
        }
        String scheme = uri.getScheme();
        if (scheme == null) {
            return;
        }
        if (discovery) {
            validateService(DISCOVERY_AGENT_FACTORY_PATH, scheme, DiscoveryAgentFactory.class);
        } else {
            validateService(TRANSPORT_FACTORY_PATH, scheme, TransportFactory.class);
        }

        Map<String, String> parameters;
        URI[] components;
        try {
            if (URISupport.isCompositeURI(uri)) {
                URISupport.CompositeData data = URISupport.parseComposite(uri);
                parameters = data.getParameters();
                components = data.getComponents();
            } else if (uri.isOpaque()) {
                // paren-less composites such as "failover:tcp://a,tcp://b?x=y"
                String ssp = uri.getRawSchemeSpecificPart();
                int query = ssp.indexOf('?');
                parameters = query >= 0 ? URISupport.parseQuery(ssp.substring(query + 1)) : null;
                components = opaqueComponents(query >= 0 ? ssp.substring(0, query) : ssp);
            } else {
                parameters = URISupport.parseParameters(uri);
                components = new URI[0];
            }
        } catch (URISyntaxException e) {
            throw new IOException("Invalid URI: " + uri + ", reason: " + e.getMessage(), e);
        }

        if (parameters != null) {
            validateWireFormat(parameters.get(WIREFORMAT_OPTION));
        }

        // the components of a discovery: transport are discovery agent URIs,
        // the components of a discovery agent (static:, masterslave:) and of
        // every other composite transport are transport URIs.
        boolean componentsAreDiscovery = !discovery && DISCOVERY_SCHEME.equalsIgnoreCase(scheme);
        for (URI component : components) {
            validate(component, componentsAreDiscovery, depth + 1);
        }
    }

    private static URI[] opaqueComponents(String ssp) {
        String[] parts = ssp.split(",");
        URI[] result = new URI[parts.length];
        int count = 0;
        for (String part : parts) {
            try {
                URI component = new URI(part.trim());
                if (component.getScheme() != null) {
                    result[count++] = component;
                }
            } catch (URISyntaxException ignore) {
                // not a nested URI
            }
        }
        URI[] trimmed = new URI[count];
        System.arraycopy(result, 0, trimmed, 0, count);
        return trimmed;
    }

    /**
     * Validates the key, then checks that the class named by the service file
     * the key selects (when it can be located) is of the required type.
     */
    public static void validateService(String path, String key, Class<?> requiredType) throws IOException {
        try {
            FactoryFinderSupport.validateKey(path, key);
        } catch (InstantiationException e) {
            throw new IOException("Invalid service key '" + key + "': " + e.getMessage(), e);
        }

        try {
            FactoryFinderSupport.validateType(path, key, requiredType);
        } catch (InstantiationException e) {
            throw new IOException("Invalid service key '" + key + "': " + e.getMessage(), e);
        }
    }

}
