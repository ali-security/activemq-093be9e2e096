package org.apache.activemq.transport.nio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertSame;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Field;
import java.net.Socket;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;

import org.apache.activemq.openwire.OpenWireFormat;
import org.apache.activemq.transport.TransportFilter;
import org.junit.Test;

public class HandshakeUpdatingSSLContextTest {

    @Test
    public void testDefaultContextIsWrapped() throws Exception {
        NIOSSLTransport transport = new NIOSSLTransport(new OpenWireFormat(), new Socket(), null, null, null);
        HandshakeUpdatingSSLContext.install(new TransportFilter(transport));

        SSLContext context = getSslContext(transport);
        assertTrue(context instanceof HandshakeUpdatingSSLContext);
        assertEquals(SSLContext.getDefault().getProtocol(), context.getProtocol());
        assertEngineIsUpdating(context.createSSLEngine());
        assertEngineIsUpdating(context.createSSLEngine("localhost", 61617));
    }

    @Test
    public void testConfiguredContextIsWrapped() throws Exception {
        SSLContext configured = SSLContext.getInstance("TLS");
        configured.init(null, null, null);
        NIOSSLTransport transport = new NIOSSLTransport(new OpenWireFormat(), new Socket(), null, null, null);
        transport.setSslContext(configured);
        HandshakeUpdatingSSLContext.install(transport);

        SSLContext context = getSslContext(transport);
        assertTrue(context instanceof HandshakeUpdatingSSLContext);
        assertSame(configured.getProvider(), context.getProvider());
        assertEquals(configured.getProtocol(), context.getProtocol());
        assertEquals(configured.getDefaultSSLParameters().getProtocols().length, context.getDefaultSSLParameters().getProtocols().length);

        HandshakeUpdatingSSLContext.install(transport);
        assertSame(context, getSslContext(transport));
    }

    @Test
    public void testOtherTransportsAreUnchanged() throws Exception {
        BrokerNIOSSLTransport brokerTransport = new BrokerNIOSSLTransport(new OpenWireFormat(), new Socket(), null, null, null);
        HandshakeUpdatingSSLContext.install(brokerTransport);
        assertNull(getSslContext(brokerTransport));

        SSLContext configured = SSLContext.getInstance("TLS");
        configured.init(null, null, null);
        SSLEngine engine = configured.createSSLEngine();
        NIOSSLTransport negotiated = new NIOSSLTransport(new OpenWireFormat(), new Socket(), engine, null, null);
        HandshakeUpdatingSSLContext.install(negotiated);
        assertNull(getSslContext(negotiated));

        HandshakeUpdatingSSLContext.install(new TransportFilter(null) {
            @Override
            public <T> T narrow(Class<T> target) {
                return null;
            }
        });
    }

    private static void assertEngineIsUpdating(SSLEngine engine) {
        assertTrue(engine instanceof HandshakeUpdatingSSLEngine);
    }

    private static SSLContext getSslContext(NIOSSLTransport transport) throws Exception {
        Field field = NIOSSLTransport.class.getDeclaredField("sslContext");
        field.setAccessible(true);
        return (SSLContext) field.get(transport);
    }
}
