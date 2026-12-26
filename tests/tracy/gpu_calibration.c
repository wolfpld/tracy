#include "tracy/TracyC.h"

int main( void )
{
#ifdef TRACY_MANUAL_LIFETIME
    ___tracy_startup_profiler();
#endif

    // Two synthetic calibrated GPU contexts, one per queue.
    struct ___tracy_gpu_new_context_data context = { 0, 1.f, 0, 1, 7 };
    ___tracy_emit_gpu_new_context( context );
    context.context = 1;
    ___tracy_emit_gpu_new_context_serial( context );

    struct ___tracy_gpu_calibration_data sample = { 1000, 1000, 0 };
    const int64_t cpuTime = ___tracy_get_time();
    ___tracy_emit_gpu_calibration_at( sample, cpuTime );
    sample.context = 1;
    ___tracy_emit_gpu_calibration_at_serial( sample, cpuTime );

    sample.gpuTime += 1000;
    ___tracy_emit_gpu_calibration_serial( sample );
    sample.context = 0;
    ___tracy_emit_gpu_calibration( sample );

#ifdef TRACY_MANUAL_LIFETIME
    ___tracy_shutdown_profiler();
#endif
    return 0;
}
