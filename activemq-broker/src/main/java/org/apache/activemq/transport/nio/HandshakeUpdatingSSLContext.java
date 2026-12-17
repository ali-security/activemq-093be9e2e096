package org.apache.activemq.transport.nio;

import java.io.IOException;
import java.lang.reflect.Field;
import java.security.KeyManagementException;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;

import javax.net.ssl.KeyManager;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLContextSpi;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLServerSocketFactory;
import javax.net.ssl.SSLSessionContext;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;

import org.apache.activemq.transport.Transport;

public final class HandshakeUpdatingSSLContext extends SSLContext {

    private HandshakeUpdatingSSLContext(SSLContext delegate, Transport transport) {
        super(new Spi(delegate, transport), delegate.getProvider(), delegate.getProtocol());
    }

    public static void install(Transport transport) throws IOException {
        NIOSSLTransport nioSslTransport = transport.narrow(NIOSSLTransport.class);
        if (nioSslTransport == null || nioSslTransport instanceof BrokerNIOSSLTransport) {
            return;
        }
        try {
            Field sslEngineField = NIOSSLTransport.class.getDeclaredField("sslEngine");
            sslEngineField.setAccessible(true);
            if (sslEngineField.get(nioSslTransport) != null) {
                return;
            }
            Field sslContextField = NIOSSLTransport.class.getDeclaredField("sslContext");
            sslContextField.setAccessible(true);
            SSLContext sslContext = (SSLContext) sslContextField.get(nioSslTransport);
            if (sslContext instanceof HandshakeUpdatingSSLContext) {
                return;
            }
            if (sslContext == null) {
                sslContext = SSLContext.getDefault();
            }
            nioSslTransport.setSslContext(new HandshakeUpdatingSSLContext(sslContext, nioSslTransport));
        } catch (NoSuchFieldException | IllegalAccessException | NoSuchAlgorithmException | RuntimeException e) {
            throw new IOException("Unable to process TLS handshake updates on " + transport, e);
        }
    }

    private static final class Spi extends SSLContextSpi {

        private final SSLContext delegate;
        private final Transport transport;

        Spi(SSLContext delegate, Transport transport) {
            this.delegate = delegate;
            this.transport = transport;
        }

        private SSLEngine wrap(SSLEngine engine) {
            HandshakeUpdatingSSLEngine updatingEngine = new HandshakeUpdatingSSLEngine(engine, false);
            updatingEngine.setTransport(transport);
            return updatingEngine;
        }

        @Override
        protected void engineInit(KeyManager[] km, TrustManager[] tm, SecureRandom sr) throws KeyManagementException {
            delegate.init(km, tm, sr);
        }

        @Override
        protected SSLSocketFactory engineGetSocketFactory() {
            return delegate.getSocketFactory();
        }

        @Override
        protected SSLServerSocketFactory engineGetServerSocketFactory() {
            return delegate.getServerSocketFactory();
        }

        @Override
        protected SSLEngine engineCreateSSLEngine() {
            return wrap(delegate.createSSLEngine());
        }

        @Override
        protected SSLEngine engineCreateSSLEngine(String host, int port) {
            return wrap(delegate.createSSLEngine(host, port));
        }

        @Override
        protected SSLSessionContext engineGetServerSessionContext() {
            return delegate.getServerSessionContext();
        }

        @Override
        protected SSLSessionContext engineGetClientSessionContext() {
            return delegate.getClientSessionContext();
        }

        @Override
        protected SSLParameters engineGetDefaultSSLParameters() {
            return delegate.getDefaultSSLParameters();
        }

        @Override
        protected SSLParameters engineGetSupportedSSLParameters() {
            return delegate.getSupportedSSLParameters();
        }
    }
}
