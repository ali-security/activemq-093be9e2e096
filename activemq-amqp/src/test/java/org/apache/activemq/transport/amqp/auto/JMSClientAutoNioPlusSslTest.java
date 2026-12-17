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
package org.apache.activemq.transport.amqp.auto;

import java.net.URI;

import javax.jms.Connection;
import javax.jms.JMSException;

import org.apache.activemq.transport.amqp.JMSClientContext;
import org.apache.activemq.transport.amqp.JMSClientSslTest;
import org.junit.Test;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * Test the JMS client when connected to the NIO+SSL transport.
 */
public class JMSClientAutoNioPlusSslTest extends JMSClientSslTest {
    protected static final Logger LOG = LoggerFactory.getLogger(JMSClientAutoNioPlusSslTest.class);

    @Override
    protected URI getBrokerURI() {
        return autoNioPlusSslURI;
    }

    @Override
    protected Connection createConnection(String clientId, boolean syncPublish) throws JMSException {
        Connection connection = JMSClientContext.INSTANCE.createConnection(getBrokerURI(), "admin", "password", clientId, syncPublish,
                enabledProtocols);
        connection.start();
        return connection;
    }

    @Override
    protected String getAdditionalConfig() {
        if (getTestName() != null && getTestName().endsWith("Tlsv13")) {
            // The build JVM limits the default server TLS protocols to TLSv1.2
            // (jdk.tls.server.protocols), which also leaves the TLSv1.3 cipher
            // suites disabled, so enable TLSv1.3 explicitly on the connector
            return "?transport.enabledProtocols=TLSv1.3&transport.enabledCipherSuites=TLS_AES_128_GCM_SHA256";
        }
        return super.getAdditionalConfig();
    }

    @Override
    protected boolean isUseTcpConnector() {
        return false;
    }

    @Override
    protected boolean isUseAutoNioPlusSslConnector() {
        return true;
    }

    @Override
    protected String getTargetConnectorName() {
        return "auto+nio+ssl";
    }

    @Test(timeout=30000)
    public void testSslHandshakeRenegotiationTlsv12() throws Exception {
        testSslHandshakeRenegotiation("TLSv1.2");
    }

    @Test(timeout=30000)
    public void testSslHandshakeRenegotiationTlsv13() throws Exception {
        testSslHandshakeRenegotiation("TLSv1.3");
    }

}
