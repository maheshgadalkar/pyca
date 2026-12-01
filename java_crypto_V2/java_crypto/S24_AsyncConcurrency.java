package com.acme.cryptoscan;

/*
 * Scenario s24 - async_concurrency
 * Bulk file-integrity pipeline: crypto inside CompletableFuture chains, ExecutorService tasks,
 * ForkJoin / parallel streams, scheduled tasks, callbacks, virtual-thread style executors, a
 * ThreadLocal digest cache, a producer/consumer queue and an event listener.
 */

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.List;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.Callable;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Consumer;
import java.util.stream.Collectors;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec; // [USED]
import javax.crypto.spec.SecretKeySpec;

public final class S24_AsyncConcurrency {

    private static final ExecutorService POOL = Executors.newFixedThreadPool(4);
    private static final ScheduledExecutorService SCHEDULER = Executors.newSingleThreadScheduledExecutor();
    private static final byte[] KEY = new byte[32];

    private static final ThreadLocal<MessageDigest> SHA256 = ThreadLocal.withInitial(() -> { // [USED]
        try {
            return MessageDigest.getInstance("SHA-256"); // [USED]
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    });

    private S24_AsyncConcurrency() {}

    // ---- CompletableFuture chain --------------------------------------------------------------------------
    static CompletableFuture<String> hashAsync(byte[] file) {
        return CompletableFuture.supplyAsync(() -> SHA256.get().digest(file), POOL) // [USED]
                .thenApply(d -> java.util.HexFormat.of().formatHex(d))
                .thenCombine(CompletableFuture.supplyAsync(() -> macBytes(file)), (hex, mac) -> hex + ":" + mac.length); // [USED]
    }

    static byte[] macBytes(byte[] file) { // [USED]
        try {
            Mac mac = Mac.getInstance("HmacSHA512"); // [USED]
            mac.init(new SecretKeySpec(KEY, "HmacSHA512")); // [USED]
            return mac.doFinal(file); // [USED]
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    // ---- ExecutorService + Callable ----------------------------------------------------------------------------
    static List<byte[]> hashAll(List<byte[]> files) throws Exception {
        List<Callable<byte[]>> tasks = files.stream()
                .map(f -> (Callable<byte[]>) () -> MessageDigest.getInstance("SHA-512").digest(f)) // [USED]
                .collect(Collectors.toList());
        List<Future<byte[]>> futures = POOL.invokeAll(tasks);
        List<byte[]> out = new java.util.ArrayList<>();
        for (Future<byte[]> f : futures) out.add(f.get());
        return out;
    }

    // ---- parallel stream -------------------------------------------------------------------------------------------
    static long parallelDigestBytes(List<byte[]> files) {
        return files.parallelStream()
                .mapToLong(f -> {
                    try {
                        return MessageDigest.getInstance("SHA3-256").digest(f).length; // [USED]
                    } catch (Exception e) {
                        return 0L;
                    }
                })
                .sum();
    }

    // ---- scheduled task --------------------------------------------------------------------------------------------
    static void scheduleRotation(Consumer<byte[]> onNewKey) {
        SCHEDULER.scheduleAtFixedRate(() -> {
            byte[] fresh = new byte[32];
            new java.security.SecureRandom().nextBytes(fresh); // [USED]
            onNewKey.accept(fresh);
        }, 0, 24, TimeUnit.HOURS);
    }

    // ---- callback-driven encryption -------------------------------------------------------------------------------------
    interface SealCallback {
        void onSealed(byte[] ciphertext);
        void onError(Exception e);
    }

    static void sealAsync(byte[] plaintext, SealCallback cb) {
        POOL.submit(() -> {
            try {
                Cipher c = Cipher.getInstance("AES/GCM/NoPadding"); // [USED]
                c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(KEY, "AES"), new GCMParameterSpec(128, new byte[12])); // [USED]
                cb.onSealed(c.doFinal(plaintext)); // [USED]
            } catch (Exception e) {
                cb.onError(e);
            }
        });
    }

    // ---- virtual threads (Java 21 API, falls back to cached pool) -------------------------------------------------------
    static int virtualThreadDigests(List<byte[]> files) throws Exception {
        ExecutorService exec;
        try {
            exec = (ExecutorService) Executors.class.getMethod("newVirtualThreadPerTaskExecutor").invoke(null);
        } catch (ReflectiveOperationException olderJdk) {
            exec = Executors.newCachedThreadPool();
        }
        AtomicInteger total = new AtomicInteger();
        List<Future<?>> fs = new java.util.ArrayList<>();
        for (byte[] f : files) {
            fs.add(exec.submit(() -> total.addAndGet(digestBlake(f).length))); // [USED]
        }
        for (Future<?> f : fs) f.get();
        exec.shutdown();
        return total.get();
    }

    static byte[] digestBlake(byte[] f) { // [USED]
        org.bouncycastle.crypto.digests.Blake2bDigest d = new org.bouncycastle.crypto.digests.Blake2bDigest(256); // [USED]
        d.update(f, 0, f.length); // [USED]
        byte[] out = new byte[32];
        d.doFinal(out, 0); // [USED]
        return out;
    }

    // ---- producer / consumer queue -------------------------------------------------------------------------------------
    static int producerConsumer(List<byte[]> files) throws Exception {
        BlockingQueue<byte[]> queue = new LinkedBlockingQueue<>();
        AtomicInteger processed = new AtomicInteger();
        Thread consumer = new Thread(() -> {
            try {
                while (true) {
                    byte[] f = queue.take();
                    if (f.length == 0) break;
                    MessageDigest.getInstance("SHA-384").digest(f); // [USED]
                    processed.incrementAndGet();
                }
            } catch (Exception e) {
                Thread.currentThread().interrupt();
            }
        });
        consumer.start();
        for (byte[] f : files) queue.put(f);
        queue.put(new byte[0]);
        consumer.join();
        return processed.get();
    }

    // ---- synchronized shared digest + event listener ----------------------------------------------------------------------
    static final class IntegrityEvents {
        private final MessageDigest running;
        private final List<Consumer<String>> listeners = new java.util.concurrent.CopyOnWriteArrayList<>();

        IntegrityEvents() throws Exception {
            running = MessageDigest.getInstance("SHA-256"); // [USED]
        }

        void onChunk(byte[] chunk) {
            synchronized (running) {
                running.update(chunk); // [USED]
            }
            listeners.forEach(l -> l.accept("chunk:" + chunk.length));
        }

        byte[] finish() {
            synchronized (running) {
                return running.digest(); // [USED]
            }
        }
    }

    public static void main(String[] args) throws Exception {
        List<byte[]> files = List.of("a".getBytes(StandardCharsets.UTF_8), "bb".getBytes(StandardCharsets.UTF_8), "ccc".getBytes(StandardCharsets.UTF_8));
        System.out.println(hashAsync(files.get(0)).get());
        System.out.println(hashAll(files).size() + parallelDigestBytes(files) + virtualThreadDigests(files) + producerConsumer(files));
        scheduleRotation(k -> System.out.println("rotated " + k.length));
        sealAsync(files.get(1), new SealCallback() {
            public void onSealed(byte[] ct) { System.out.println(ct.length); }
            public void onError(Exception e) { e.printStackTrace(); }
        });
        IntegrityEvents ev = new IntegrityEvents();
        ev.onChunk(files.get(2));
        System.out.println(ev.finish().length);
        POOL.shutdown();
        SCHEDULER.shutdownNow();
    }
}
