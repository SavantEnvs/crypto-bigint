// Leak detection off by default for every ASan-instrumented target (build-time only; ASan stays on).
extern "C" int __lsan_is_turned_off() { return 1; }
