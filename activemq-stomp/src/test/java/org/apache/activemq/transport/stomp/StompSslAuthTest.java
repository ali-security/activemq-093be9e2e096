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
package org.apache.activemq.transport.stomp;

import java.io.IOException;
import java.net.Socket;

import org.apache.activemq.ActiveMQConnectionFactory;
import org.apache.activemq.broker.BrokerPlugin;
import org.apache.activemq.broker.TransportConnector;
import org.apache.activemq.security.JaasCertificateAuthenticationPlugin;
import org.junit.Test;

public class StompSslAuthTest extends StompTest {

    @Override
    protected boolean isUseTcpConnector() {
        return false;
    }

    @Override
    protected boolean isUseSslConnector() {
        return true;
    }

    @Override
    protected BrokerPlugin configureAuthentication() throws Exception {
        JaasCertificateAuthenticationPlugin plugin = new JaasCertificateAuthenticationPlugin();
        plugin.setConfiguration("cert-login");
        return plugin;
    }

    @Override
    protected Socket createSocket() throws IOException {
        return createSslSocket("127.0.0.1", this.sslPort, this.clientSslProtocol);
    }

    @Override
    public void addOpenWireConnector() throws Exception {
        TransportConnector connector = brokerService.addConnector("ssl://0.0.0.0:0?transport.needClientAuth=true");
        cf = new ActiveMQConnectionFactory(connector.getPublishableConnectString() + "?socket.verifyHostName=false");
    }

    @Override
    protected String getAdditionalConfig() {
        String config = "?needClientAuth=true&transport.verifyHostName=false";
        return isTlsv13Test() ? config + "&" + getTlsv13ConnectorOptions() : config;
    }

    // NOOP - These operations handled by jaas cert login module
    @Override
    public void testSubscribeWithReceiptNotAuthorized() throws Exception {
    }

    @Override
    public void testConnectNotAuthenticatedWrongUser() throws Exception {
    }

    @Override
    public void testConnectNotAuthenticatedWrongPassword() throws Exception {
    }

    @Override
    public void testSendNotAuthorized() throws Exception {
    }

    @Override
    public void testSubscribeNotAuthorized() throws Exception {
    }

    @Override
    public void testJMSXUserIDIsSetInMessage() throws Exception {
    }

    @Override
    public void testJMSXUserIDIsSetInStompMessage() throws Exception {
    }

    @Override
    public void testClientSetMessageIdIsIgnored() throws Exception {
    }

    @Override
    @Test(timeout = 60000)
    public void testHandshakeRenegotiationTlsv12() throws Exception {
        super.testHandshakeRenegotiationTlsv12();
    }

    @Override
    @Test(timeout = 60000)
    public void testHandshakeRenegotiationTlsv13() throws Exception {
        super.testHandshakeRenegotiationTlsv13();
    }
}
