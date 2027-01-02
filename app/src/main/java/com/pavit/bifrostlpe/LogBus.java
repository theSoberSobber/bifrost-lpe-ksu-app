package com.pavit.bifrostlpe;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

/** Tiny in-process log bus between LoadService and MainActivity. */
public final class LogBus {
    public interface Listener { void onLog(String line); }

    private static final StringBuilder LOG = new StringBuilder();
    private static final List<Listener> LISTENERS = new CopyOnWriteArrayList<>();

    private LogBus() {}

    public static void log(String line) {
        LOG.append(line).append('\n');
        for (Listener l : LISTENERS) l.onLog(line);
    }

    public static String dump() {
        return LOG.toString();
    }

    public static void clear() {
        LOG.setLength(0);
    }

    public static void addListener(Listener l) { LISTENERS.add(l); }
    public static void removeListener(Listener l) { LISTENERS.remove(l); }
}
