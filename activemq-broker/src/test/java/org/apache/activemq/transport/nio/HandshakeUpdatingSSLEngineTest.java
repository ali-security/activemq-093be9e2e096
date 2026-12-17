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
package org.apache.activemq.transport.nio;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;

import java.io.ByteArrayOutputStream;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.ByteBuffer;
import java.nio.channels.Channels;
import java.util.ArrayDeque;
import java.util.Deque;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLEngineResult;
import javax.net.ssl.SSLEngineResult.HandshakeStatus;
import javax.net.ssl.SSLEngineResult.Status;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLSession;

import org.apache.activemq.transport.Transport;
import org.apache.activemq.transport.TransportFilter;
import org.apache.activemq.transport.tcp.TimeStampStream;
import org.junit.Before;
import org.junit.Test;

/**
 * Verifies the engine the broker hands to the STOMP, MQTT and AMQP NIO SSL
 * transports processes the handshake updates (TLSv1.2 renegotiation and
 * TLSv1.3 KeyUpdate) requested by clients instead of stalling the connection.
 */
public class HandshakeUpdatingSSLEngineTest {

    private ScriptedEngine delegate;
    private HandshakeUpdatingSSLEngine engine;
    private ByteArrayOutputStream written;

    @Before
    public void setUp() throws Exception {
        delegate = new ScriptedEngine();
        engine = new HandshakeUpdatingSSLEngine(delegate);
        written = new ByteArrayOutputStream();
        final NIOOutputStream outputStream = new NIOOutputStream(Channels.newChannel(written));
        outputStream.setEngine(engine);
        engine.setTransport(createTransport(outputStream));
    }

    // TLSv1.2 renegotiation: the ClientHello needs delegated tasks and the
    // server flight to be sent before the client continues
    @Test(timeout = 30000)
    public void testRenegotiationIsProcessed() throws Exception {
        delegate.statusAfterTask = HandshakeStatus.NEED_WRAP;
        delegate.statusAfterWrap = HandshakeStatus.NEED_UNWRAP;
        delegate.addUnwrap(10, 0, HandshakeStatus.NEED_TASK, null);
        // application data the client sent during the renegotiation, read
        // while the server flight is still pending
        delegate.addUnwrap(5, 4, HandshakeStatus.NEED_WRAP, null);

        ByteBuffer plain = ByteBuffer.allocate(1024);
        SSLEngineResult result = engine.unwrap(ByteBuffer.allocate(15), plain);

        assertEquals(1, delegate.tasksRun);
        assertEquals(1, delegate.wraps);
        assertEquals(ScriptedEngine.WRAP_OUTPUT.length, written.size());
        assertEquals(Status.OK, result.getStatus());
        assertEquals(15, result.bytesConsumed());
        assertEquals(4, result.bytesProduced());
        assertEquals(4, plain.position());
        // the data read must be processed by the transport while the handshake continues
        assertNotEquals(HandshakeStatus.NEED_UNWRAP, result.getHandshakeStatus());
        assertNotEquals(HandshakeStatus.NEED_TASK, result.getHandshakeStatus());
        assertNotEquals(HandshakeStatus.NEED_WRAP, result.getHandshakeStatus());
    }

    // TLSv1.2 renegotiation without application data: the engine must ask to
    // unwrap the rest of the handshake instead of waiting on a delegated task
    @Test(timeout = 30000)
    public void testRenegotiationWaitsForClient() throws Exception {
        delegate.statusAfterTask = HandshakeStatus.NEED_WRAP;
        delegate.statusAfterWrap = HandshakeStatus.NEED_UNWRAP;
        delegate.addUnwrap(10, 0, HandshakeStatus.NEED_TASK, null);

        SSLEngineResult result = engine.unwrap(ByteBuffer.allocate(10), ByteBuffer.allocate(1024));

        assertEquals(1, delegate.tasksRun);
        assertEquals(1, delegate.wraps);
        assertEquals(ScriptedEngine.WRAP_OUTPUT.length, written.size());
        assertEquals(Status.OK, result.getStatus());
        assertEquals(10, result.bytesConsumed());
        assertEquals(0, result.bytesProduced());
        assertEquals(HandshakeStatus.NEED_UNWRAP, result.getHandshakeStatus());
    }

    // TLSv1.3 KeyUpdate messages requesting an update must be answered and the
    // records that follow them read
    @Test(timeout = 30000)
    public void testKeyUpdatesAreProcessed() throws Exception {
        delegate.statusAfterWrap = HandshakeStatus.NOT_HANDSHAKING;
        for (int i = 0; i < 100; i++) {
            delegate.addUnwrap(1, 0, HandshakeStatus.NEED_WRAP, null);
        }
        delegate.addUnwrap(5, 4, HandshakeStatus.NOT_HANDSHAKING, null);

        SSLEngineResult result = engine.unwrap(ByteBuffer.allocate(105), ByteBuffer.allocate(1024));

        assertEquals(100, delegate.wraps);
        assertEquals(100 * ScriptedEngine.WRAP_OUTPUT.length, written.size());
        assertEquals(Status.OK, result.getStatus());
        assertEquals(105, result.bytesConsumed());
        assertEquals(4, result.bytesProduced());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, result.getHandshakeStatus());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, engine.getHandshakeStatus());
    }

    @Test(timeout = 30000)
    public void testFinishedIsReported() throws Exception {
        delegate.addUnwrap(10, 0, HandshakeStatus.NOT_HANDSHAKING, HandshakeStatus.FINISHED);

        SSLEngineResult result = engine.unwrap(ByteBuffer.allocate(10), ByteBuffer.allocate(1024));

        assertEquals(HandshakeStatus.FINISHED, result.getHandshakeStatus());
        assertEquals(10, result.bytesConsumed());
        assertEquals(0, delegate.wraps);
    }

    // An engine that does not advance must not spin the reading thread
    @Test(timeout = 30000)
    public void testHandshakeUpdatesAreBounded() throws Exception {
        delegate.statusAfterWrap = HandshakeStatus.NEED_WRAP;
        delegate.addUnwrap(10, 0, HandshakeStatus.NEED_WRAP, null);

        SSLEngineResult result = engine.unwrap(ByteBuffer.allocate(10), ByteBuffer.allocate(1024));

        assertEquals(HandshakeUpdatingSSLEngine.MAX_HANDSHAKE_UPDATES, delegate.wraps);
        assertEquals(HandshakeStatus.NEED_WRAP, result.getHandshakeStatus());
    }

    @Test(timeout = 30000)
    public void testWithoutTransportStarted() throws Exception {
        engine.setTransport(createTransport(null));
        delegate.addUnwrap(10, 0, HandshakeStatus.NEED_WRAP, null);

        SSLEngineResult result = engine.unwrap(ByteBuffer.allocate(10), ByteBuffer.allocate(1024));

        assertEquals(0, delegate.wraps);
        assertEquals(10, result.bytesConsumed());
        assertEquals(HandshakeStatus.NEED_WRAP, result.getHandshakeStatus());
    }

    @Test(timeout = 30000)
    public void testUpdatesAreProcessedOnceEstablished() throws Exception {
        engine = new HandshakeUpdatingSSLEngine(delegate, false);
        final NIOOutputStream outputStream = new NIOOutputStream(Channels.newChannel(written));
        outputStream.setEngine(engine);
        engine.setTransport(createTransport(outputStream));
        delegate.statusAfterWrap = HandshakeStatus.NOT_HANDSHAKING;
        delegate.addUnwrap(10, 0, HandshakeStatus.NEED_WRAP, null);
        delegate.addUnwrap(10, 0, HandshakeStatus.NOT_HANDSHAKING, HandshakeStatus.FINISHED);
        delegate.addUnwrap(1, 0, HandshakeStatus.NEED_WRAP, null);
        delegate.addUnwrap(5, 4, HandshakeStatus.NOT_HANDSHAKING, null);

        SSLEngineResult result = engine.unwrap(ByteBuffer.allocate(10), ByteBuffer.allocate(1024));
        assertEquals(0, delegate.wraps);
        assertEquals(HandshakeStatus.NEED_WRAP, result.getHandshakeStatus());

        outputStream.write(ByteBuffer.allocate(0));
        assertEquals(1, delegate.wraps);

        result = engine.unwrap(ByteBuffer.allocate(10), ByteBuffer.allocate(1024));
        assertEquals(HandshakeStatus.FINISHED, result.getHandshakeStatus());
        assertEquals(1, delegate.wraps);

        result = engine.unwrap(ByteBuffer.allocate(6), ByteBuffer.allocate(1024));
        assertEquals(2, delegate.wraps);
        assertEquals(2 * ScriptedEngine.WRAP_OUTPUT.length, written.size());
        assertEquals(6, result.bytesConsumed());
        assertEquals(4, result.bytesProduced());
        assertEquals(HandshakeStatus.NOT_HANDSHAKING, result.getHandshakeStatus());
    }

    @Test
    public void testDelegates() throws Exception {
        assertEquals(delegate.getSession(), engine.getSession());
        assertEquals(delegate.getPeerHost(), engine.getPeerHost());
        assertEquals(delegate.getPeerPort(), engine.getPeerPort());
        engine.setNeedClientAuth(true);
        assertEquals(true, delegate.getNeedClientAuth());
    }

    private static Transport createTransport(final NIOOutputStream outputStream) {
        return new TransportFilter(null) {
            @Override
            public <T> T narrow(Class<T> target) {
                if (target == TimeStampStream.class) {
                    return target.cast(outputStream);
                }
                return null;
            }
        };
    }

    /**
     * SSLEngine following a script of unwrap results, behaving like the JDK
     * engine: no data is read while delegated tasks are pending.
     */
    private static class ScriptedEngine extends SSLEngine {

        static final byte[] WRAP_OUTPUT = new byte[] {1, 2, 3};

        private final Deque<int[]> unwraps = new ArrayDeque<int[]>();
        private final Deque<HandshakeStatus[]> unwrapStatus = new ArrayDeque<HandshakeStatus[]>();
        private final SSLSession session = createSession();

        HandshakeStatus status = HandshakeStatus.NOT_HANDSHAKING;
        HandshakeStatus statusAfterTask = HandshakeStatus.NOT_HANDSHAKING;
        HandshakeStatus statusAfterWrap = HandshakeStatus.NOT_HANDSHAKING;
        int tasksRun;
        int wraps;
        boolean needClientAuth;

        ScriptedEngine() {
            super("localhost", 61617);
        }

        void addUnwrap(int consume, int produce, HandshakeStatus newStatus, HandshakeStatus reported) {
            unwraps.add(new int[] {consume, produce});
            unwrapStatus.add(new HandshakeStatus[] {newStatus, reported});
        }

        @Override
        public SSLEngineResult unwrap(ByteBuffer src, ByteBuffer[] dsts, int offset, int length) throws SSLException {
            if (status == HandshakeStatus.NEED_TASK) {
                return new SSLEngineResult(Status.OK, status, 0, 0);
            }
            if (unwraps.isEmpty() || !src.hasRemaining()) {
                return new SSLEngineResult(Status.BUFFER_UNDERFLOW, status, 0, 0);
            }
            int[] step = unwraps.poll();
            HandshakeStatus[] stepStatus = unwrapStatus.poll();
            src.position(src.position() + step[0]);
            dsts[offset].put(new byte[step[1]]);
            status = stepStatus[0];
            return new SSLEngineResult(Status.OK, stepStatus[1] != null ? stepStatus[1] : status, step[0], step[1]);
        }

        @Override
        public SSLEngineResult wrap(ByteBuffer[] srcs, int offset, int length, ByteBuffer dst) throws SSLException {
            if (status != HandshakeStatus.NEED_WRAP) {
                return new SSLEngineResult(Status.OK, status, 0, 0);
            }
            wraps++;
            dst.put(WRAP_OUTPUT);
            status = statusAfterWrap;
            return new SSLEngineResult(Status.OK, status, 0, WRAP_OUTPUT.length);
        }

        @Override
        public Runnable getDelegatedTask() {
            if (status != HandshakeStatus.NEED_TASK) {
                return null;
            }
            return new Runnable() {
                @Override
                public void run() {
                    tasksRun++;
                    status = statusAfterTask;
                }
            };
        }

        @Override
        public HandshakeStatus getHandshakeStatus() {
            return status;
        }

        @Override
        public SSLSession getSession() {
            return session;
        }

        @Override
        public void closeInbound() throws SSLException {
        }

        @Override
        public boolean isInboundDone() {
            return false;
        }

        @Override
        public void closeOutbound() {
        }

        @Override
        public boolean isOutboundDone() {
            return false;
        }

        @Override
        public String[] getSupportedCipherSuites() {
            return new String[0];
        }

        @Override
        public String[] getEnabledCipherSuites() {
            return new String[0];
        }

        @Override
        public void setEnabledCipherSuites(String[] suites) {
        }

        @Override
        public String[] getSupportedProtocols() {
            return new String[0];
        }

        @Override
        public String[] getEnabledProtocols() {
            return new String[0];
        }

        @Override
        public void setEnabledProtocols(String[] protocols) {
        }

        @Override
        public void beginHandshake() throws SSLException {
        }

        @Override
        public void setUseClientMode(boolean mode) {
        }

        @Override
        public boolean getUseClientMode() {
            return false;
        }

        @Override
        public void setNeedClientAuth(boolean need) {
            needClientAuth = need;
        }

        @Override
        public boolean getNeedClientAuth() {
            return needClientAuth;
        }

        @Override
        public void setWantClientAuth(boolean want) {
        }

        @Override
        public boolean getWantClientAuth() {
            return false;
        }

        @Override
        public void setEnableSessionCreation(boolean flag) {
        }

        @Override
        public boolean getEnableSessionCreation() {
            return false;
        }

        private static SSLSession createSession() {
            return (SSLSession) Proxy.newProxyInstance(SSLSession.class.getClassLoader(),
                    new Class<?>[] {SSLSession.class}, new InvocationHandler() {
                        @Override
                        public Object invoke(Object proxy, Method method, Object[] args) {
                            Class<?> type = method.getReturnType();
                            if ("equals".equals(method.getName())) {
                                return proxy == args[0];
                            } else if ("hashCode".equals(method.getName())) {
                                return System.identityHashCode(proxy);
                            } else if ("toString".equals(method.getName())) {
                                return "ScriptedSession";
                            } else if (type == int.class) {
                                return 17 * 1024;
                            } else if (type == long.class) {
                                return 0L;
                            } else if (type == boolean.class) {
                                return false;
                            }
                            return null;
                        }
                    });
        }
    }
}
