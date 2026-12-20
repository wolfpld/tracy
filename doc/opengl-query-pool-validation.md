# OpenGL timestamp query pool validation

Define `TRACY_GPU_TIMESTAMP_QUERY_LIMIT_GL=4096` in the compiler definitions of every translation unit that includes TracyOpenGL.hpp. The default is 65536; valid values are 3 through 65536 inclusive. The setting must be identical across translation units.

One ring slot is reserved; each GPU zone consumes two timestamp queries. Call TracyGpuCollect regularly. The existing assertion-based exhaustion behavior is retained; applications must not exhaust the ring, including in release builds. This change does not implement runtime recovery.

Validation: compile the enabled OpenGL header with default, 4096 and 65536 settings in debug and release; reject 0, 2 and 65537. Hardware validation on Adreno 663 remains required (see upstream issue #1487).
