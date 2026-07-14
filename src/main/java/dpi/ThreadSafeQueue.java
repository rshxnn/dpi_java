package dpi;

import java.util.ArrayDeque;
import java.util.Queue;
import java.util.concurrent.locks.Condition;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Bounded, thread-safe producer-consumer queue.
 * Java equivalent of TSQueue<T> in thread_safe_queue.h
 *
 * Uses a ReentrantLock + two Conditions (notEmpty, notFull) — the same
 * pattern as the C++ mutex + condition_variable pair.
 *
 * @param <T> element type
 */
public class ThreadSafeQueue<T> {

    private final Queue<T>    queue;
    private final int         capacity;
    private final ReentrantLock lock     = new ReentrantLock();
    private final Condition   notEmpty  = lock.newCondition();
    private final Condition   notFull   = lock.newCondition();
    private volatile boolean  shutdown  = false;

    public ThreadSafeQueue(int capacity) {
        this.capacity = capacity;
        this.queue    = new ArrayDeque<>(capacity);
    }

    /**
     * Push an item, blocking if the queue is full.
     * Equivalent to TSQueue::push() in the C++ version.
     *
     * @return false if the queue has been shut down
     */
    public boolean push(T item) throws InterruptedException {
        lock.lock();
        try {
            while (queue.size() >= capacity && !shutdown) {
                notFull.await();
            }
            if (shutdown) return false;
            queue.add(item);
            notEmpty.signal();
            return true;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Pop an item, blocking until one is available.
     * Equivalent to TSQueue::pop() in the C++ version.
     *
     * @return the item, or null if the queue has been shut down and is empty
     */
    public T pop() throws InterruptedException {
        lock.lock();
        try {
            while (queue.isEmpty() && !shutdown) {
                notEmpty.await();
            }
            if (queue.isEmpty()) return null;   // shutdown + empty
            T item = queue.poll();
            notFull.signal();
            return item;
        } finally {
            lock.unlock();
        }
    }

    /**
     * Signal all waiting threads to wake up and exit.
     * Called when no more items will be pushed.
     */
    public void shutdown() {
        lock.lock();
        try {
            shutdown = true;
            notEmpty.signalAll();
            notFull.signalAll();
        } finally {
            lock.unlock();
        }
    }

    public int size() {
        lock.lock();
        try { return queue.size(); } finally { lock.unlock(); }
    }

    public boolean isShutdown() { return shutdown; }
}
