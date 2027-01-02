#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <thread>
#include <vector>

#ifndef TRACY_GPU_TIMESTAMP_QUERY_LIMIT_GL
#  define TRACY_GPU_TIMESTAMP_QUERY_LIMIT_GL 8
#endif
#if !defined TRACY_OPENGL_AUTO_CALIBRATION && !defined TRACY_TEST_NO_AUTO_CALIBRATION
#  define TRACY_OPENGL_AUTO_CALIBRATION
#endif

#include "tracy/Tracy.hpp"
#include "client/TracyProfiler.hpp"
#include "client/TracyCallstack.hpp"
#include "common/TracyAlign.hpp"
#include "common/TracyAlloc.hpp"
#include "common/TracyAssert.hpp"

namespace
{

using GLint = int32_t;
using GLuint = uint32_t;
using GLenum = uint32_t;
using GLsizei = int32_t;
using GLint64 = int64_t;
using GLuint64 = uint64_t;
using GLubyte = uint8_t;

#define GL_FALSE 0
#define GL_TRUE 1
#define GL_NO_ERROR 0
#define GL_EXTENSIONS 0x1F03
#define GL_TIMESTAMP 0x8E28
#define GL_QUERY_COUNTER_BITS 0x8864
#define GL_QUERY_RESULT 0x8866
#define GL_QUERY_RESULT_AVAILABLE 0x8867
#define GL_VERSION_3_0 1

struct MockSample
{
    uint64_t gpuTime;
    int delayUs;
};

struct MockGlState
{
    GLint64 getterTimestamp = 0;
    int getterCalls = 0;
    GLuint nextQueryObj = 100;
    int queryCounterCalls = 0;
    int getResultCalls = 0;
    std::vector<GLuint> counterQueryObjs;
    std::vector<GLuint> resultQueryObjs;
    std::vector<int64_t> sampleSubmitCpu;
    std::vector<int64_t> sampleResultCpu;
    std::vector<MockSample> sampleScript;
    size_t sampleIndex = 0;
    uint64_t defaultQueryTimestamp = 0;
    bool queriesAvailable = false;
    std::vector<tracy::QueueItem> items;

    void Reset()
    {
        getterTimestamp = 0;
        getterCalls = 0;
        queryCounterCalls = 0;
        getResultCalls = 0;
        counterQueryObjs.clear();
        resultQueryObjs.clear();
        sampleSubmitCpu.clear();
        sampleResultCpu.clear();
        sampleScript.clear();
        sampleIndex = 0;
        defaultQueryTimestamp = 0;
        queriesAvailable = false;
        items.clear();
    }
};

MockGlState g_mock;

void SpinMicros( int us )
{
    if( us <= 0 ) return;
    const auto target = std::chrono::steady_clock::now() + std::chrono::microseconds( us );
    while( std::chrono::steady_clock::now() < target ) {}
}

GLenum glGetError() { return GL_NO_ERROR; }

void glGetIntegerv( GLenum pname, GLint* data )
{
    if( pname == 0x821B ) *data = 3;      // GL_MAJOR_VERSION
    else if( pname == 0x821D ) *data = 1; // GL_NUM_EXTENSIONS
    else *data = 0;
}

const GLubyte* glGetString( GLenum ) { return (const GLubyte*)"GL_EXT_disjoint_timer_query"; }

const GLubyte* glGetStringi( GLenum, GLuint idx )
{
    return idx == 0 ? (const GLubyte*)"GL_EXT_disjoint_timer_query" : nullptr;
}

void glGetQueryiv( GLenum, GLenum pname, GLint* params )
{
    if( pname == GL_QUERY_COUNTER_BITS ) *params = 40;
}

void glGenQueries( GLsizei n, GLuint* ids )
{
    for( GLsizei i = 0; i < n; i++ ) ids[i] = g_mock.nextQueryObj++;
}

void glGetInteger64v( GLenum pname, GLint64* data )
{
    if( pname == GL_TIMESTAMP )
    {
        g_mock.getterCalls++;
        *data = g_mock.getterTimestamp;
    }
}

void glQueryCounter( GLuint id, GLenum target )
{
    if( target == GL_TIMESTAMP )
    {
        g_mock.queryCounterCalls++;
        g_mock.counterQueryObjs.push_back( id );
        g_mock.sampleSubmitCpu.push_back( tracy::Profiler::GetTime() );
    }
}

void glGetQueryObjectiv( GLuint, GLenum pname, GLint* params )
{
    if( pname == GL_QUERY_RESULT_AVAILABLE ) *params = g_mock.queriesAvailable ? GL_TRUE : GL_FALSE;
}

void glGetQueryObjectui64v( GLuint id, GLenum pname, GLuint64* params )
{
    if( pname == GL_QUERY_RESULT )
    {
        g_mock.getResultCalls++;
        g_mock.resultQueryObjs.push_back( id );
        uint64_t val = g_mock.defaultQueryTimestamp;
        if( g_mock.sampleIndex < g_mock.sampleScript.size() )
        {
            const auto& s = g_mock.sampleScript[g_mock.sampleIndex++];
            SpinMicros( s.delayUs );
            val = s.gpuTime;
        }
        g_mock.sampleResultCpu.push_back( tracy::Profiler::GetTime() );
        *params = val;
    }
}

void RecordQueueItem( const tracy::QueueItem& item )
{
    g_mock.items.push_back( item );
}

} // namespace

#undef TracyLfqPrepare
#undef TracyLfqCommit
#define TracyLfqPrepare( _type ) \
    tracy::QueueItem __testItem = {}; \
    tracy::QueueItem* item = &__testItem; \
    tracy::MemWrite( &item->hdr.type, _type )
#define TracyLfqCommit \
    RecordQueueItem( *item )

#ifdef __APPLE__
#  ifdef __clang__
#    pragma clang diagnostic push
#    pragma clang diagnostic ignored "-Wbuiltin-macro-redefined"
#  endif
#  pragma push_macro("__APPLE__")
#  undef __APPLE__
#  include "tracy/TracyOpenGL.hpp"
#  pragma pop_macro("__APPLE__")
#  ifdef __clang__
#    pragma clang diagnostic pop
#  endif
#else
#  include "tracy/TracyOpenGL.hpp"
#endif

namespace
{

#define CHECK( cond ) \
    do \
    { \
        if( !( cond ) ) \
        { \
            std::fprintf( stderr, "FAIL at %s:%d: %s\n", __FILE__, __LINE__, #cond ); \
            std::exit( 1 ); \
        } \
    } while( 0 )

const tracy::QueueItem* FindSingleItem( tracy::QueueType type )
{
    const tracy::QueueItem* found = nullptr;
    for( const auto& it : g_mock.items )
    {
        if( it.hdr.type == type )
        {
            CHECK( found == nullptr );
            found = &it;
        }
    }
    return found;
}

void TestNonzeroGetterPath()
{
    g_mock.Reset();
    g_mock.getterTimestamp = 912345678901LL;
    g_mock.defaultQueryTimestamp = 111111111111ULL;

    const int64_t cpuBefore = tracy::Profiler::GetTime();
    tracy::GpuCtx ctx;
    const int64_t cpuAfter = tracy::Profiler::GetTime();

    CHECK( g_mock.getterCalls == 1 );
    CHECK( g_mock.queryCounterCalls == 0 );
    CHECK( g_mock.getResultCalls == 0 );

    const auto* item = FindSingleItem( tracy::QueueType::GpuNewContext );
    CHECK( item != nullptr );
    CHECK( item->gpuNewContext.gpuTime == 912345678901LL );
    CHECK( item->gpuNewContext.cpuTime >= cpuBefore );
    CHECK( item->gpuNewContext.cpuTime <= cpuAfter );
}

void TestZeroGetterFallbackShortestBracket()
{
    g_mock.Reset();
    g_mock.getterTimestamp = 0;
    const GLuint expectedSlot0Obj = g_mock.nextQueryObj;

    // Sample 2 returns 0 (must be ignored even though fast).
    // Sample 4 is the shortest nonzero bracket and must be selected.
    const uint64_t kExpectedGpu = 813024000000ULL;
    g_mock.sampleScript = {
        { 813020000000ULL, 2500 },
        { 813021000000ULL, 2500 },
        { 0ULL,               0 },
        { 813023000000ULL, 2500 },
        { kExpectedGpu,       0 },
        { 813025000000ULL, 2500 },
        { 813026000000ULL, 2500 },
        { 813027000000ULL, 2500 },
    };

    tracy::GpuCtx ctx;

    CHECK( g_mock.getterCalls == 1 );
    CHECK( g_mock.queryCounterCalls == 8 );
    CHECK( g_mock.getResultCalls == 8 );
    CHECK( g_mock.counterQueryObjs.size() == 8 );
    CHECK( g_mock.resultQueryObjs.size() == 8 );
    for( size_t i = 0; i < 8; i++ )
    {
        CHECK( g_mock.counterQueryObjs[i] == expectedSlot0Obj );
        CHECK( g_mock.resultQueryObjs[i] == expectedSlot0Obj );
    }

    const auto* item = FindSingleItem( tracy::QueueType::GpuNewContext );
    CHECK( item != nullptr );
    CHECK( item->gpuNewContext.gpuTime == (int64_t)kExpectedGpu );
    // Midpoint of sample 4 must lie between sample 3's result and sample 5's submit.
    CHECK( item->gpuNewContext.cpuTime >= g_mock.sampleResultCpu[3] );
    CHECK( item->gpuNewContext.cpuTime <= g_mock.sampleSubmitCpu[5] );

#ifndef TRACY_ON_DEMAND
    // Verify ring indices were not advanced: the very first GPU zone must get queryId 0
    // and reuse m_query[0].
    g_mock.items.clear();
    g_mock.counterQueryObjs.clear();
    tracy::GetGpuCtx().ptr = &ctx;
    {
        static constexpr tracy::SourceLocationData srcloc { "zone0", "Test", __FILE__, (uint32_t)__LINE__, 0 };
        tracy::GpuCtxScope scope( &srcloc, true );
    }
    tracy::GetGpuCtx().ptr = nullptr;

    CHECK( g_mock.counterQueryObjs.size() == 2 );
    CHECK( g_mock.counterQueryObjs[0] == expectedSlot0Obj );
    CHECK( g_mock.counterQueryObjs[1] == expectedSlot0Obj + 1 );

    int beginQueryId = -1;
    int endQueryId = -1;
    for( const auto& it : g_mock.items )
    {
        if( it.hdr.type == tracy::QueueType::GpuZoneBegin || it.hdr.type == tracy::QueueType::GpuZoneBeginCallstack )
            beginQueryId = it.gpuZoneBegin.queryId;
        else if( it.hdr.type == tracy::QueueType::GpuZoneEnd )
            endQueryId = it.gpuZoneEnd.queryId;
    }
    CHECK( beginQueryId == 0 );
    CHECK( endQueryId == 1 );
#endif
}

void TestZeroGetterAllQueriesZero()
{
    g_mock.Reset();
    g_mock.getterTimestamp = 0;
    g_mock.defaultQueryTimestamp = 0;

    const int64_t cpuBefore = tracy::Profiler::GetTime();
    tracy::GpuCtx ctx;
    const int64_t cpuAfter = tracy::Profiler::GetTime();

    CHECK( g_mock.getterCalls == 1 );
    CHECK( g_mock.queryCounterCalls == 8 );
    CHECK( g_mock.getResultCalls == 8 );

    const auto* item = FindSingleItem( tracy::QueueType::GpuNewContext );
    CHECK( item != nullptr );
    CHECK( item->gpuNewContext.gpuTime == 0 );
    CHECK( item->gpuNewContext.cpuTime >= cpuBefore );
    CHECK( item->gpuNewContext.cpuTime <= cpuAfter );
}

#if !defined TRACY_ON_DEMAND && defined TRACY_OPENGL_AUTO_CALIBRATION
void TestRecalibrateZeroAndNonzeroPaths()
{
    // Create three contexts before a single ~1.05s sleep so all three are eligible
    // for Recalibrate() simultaneously.
    g_mock.Reset();
    g_mock.getterTimestamp = 0;
    g_mock.defaultQueryTimestamp = 813000000000ULL;
    const GLuint zeroCtxBaseObj = g_mock.nextQueryObj;
    tracy::GpuCtx zeroCtx;

    g_mock.Reset();
    g_mock.getterTimestamp = 500000000000LL;
    tracy::GpuCtx nonzeroCtx;

    g_mock.Reset();
    g_mock.getterTimestamp = 0;
    g_mock.defaultQueryTimestamp = 700000000000ULL;
    tracy::GpuCtx failingCtx;

    // Fill zeroCtx to maximum non-stalling capacity (QueryCount - 1 = 7 pending queries):
    // slots 0..5 via 3 zones (6 queries), plus slot 6 by keeping a 4th scope open until
    // after Collect(). Actually 3 completed scopes leave slots 0..5 pending and m_head = 6,
    // and opening a 4th scope takes slot 6 leaving m_head = 7 (the sole free slot).
    g_mock.Reset();
    g_mock.queriesAvailable = false;
    tracy::GetGpuCtx().ptr = &zeroCtx;
    static constexpr tracy::SourceLocationData srcloc { "inflight", "Test", __FILE__, (uint32_t)__LINE__, 0 };
    for( int i = 0; i < 3; i++ )
    {
        tracy::GpuCtxScope scope( &srcloc, true );
    }

    std::this_thread::sleep_for( std::chrono::milliseconds( 1050 ) );

    {
        tracy::GpuCtxScope openScope( &srcloc, true );
        // Pending slots are 0..6 (7 of 8); m_head == 7, m_tail == 0.
        g_mock.Reset();
        g_mock.getterTimestamp = 0;
        g_mock.queriesAvailable = false;
        const uint64_t kCalibGpu = 814050000000ULL;
        g_mock.sampleScript = {
            { 814010000000ULL, 2000 },
            { 814020000000ULL, 2000 },
            { kCalibGpu,          0 },
            { 814060000000ULL, 2000 },
            { 814070000000ULL, 2000 },
            { 814080000000ULL, 2000 },
            { 814090000000ULL, 2000 },
            { 814100000000ULL, 2000 },
        };

        zeroCtx.Collect();

        CHECK( g_mock.getterCalls == 1 );
        CHECK( g_mock.queryCounterCalls == 8 );
        CHECK( g_mock.getResultCalls == 8 );
        const GLuint expectedHeadObj = zeroCtxBaseObj + 7;
        for( size_t i = 0; i < 8; i++ )
        {
            CHECK( g_mock.counterQueryObjs[i] == expectedHeadObj );
            CHECK( g_mock.resultQueryObjs[i] == expectedHeadObj );
        }
        const auto* cal = FindSingleItem( tracy::QueueType::GpuCalibration );
        CHECK( cal != nullptr );
        CHECK( cal->gpuCalibration.gpuTime == (int64_t)kCalibGpu );
        CHECK( cal->gpuCalibration.cpuDelta > 0 );
        CHECK( cal->gpuCalibration.cpuTime >= g_mock.sampleResultCpu[1] );
        CHECK( cal->gpuCalibration.cpuTime <= g_mock.sampleSubmitCpu[3] );

        // Closing openScope uses NextQueryId() while ring is full (head=7, tail=0),
        // which drains slot 0 and allocates slot 7 (proving m_head stayed 7).
        g_mock.items.clear();
        g_mock.counterQueryObjs.clear();
        g_mock.defaultQueryTimestamp = 814200000000ULL;
    }
    tracy::GetGpuCtx().ptr = nullptr;

    CHECK( g_mock.counterQueryObjs.size() == 1 );
    CHECK( g_mock.counterQueryObjs[0] == zeroCtxBaseObj + 7 );
    const auto* drained0 = FindSingleItem( tracy::QueueType::GpuTime );
    CHECK( drained0 != nullptr );
    CHECK( drained0->gpuTime.queryId == 0 );

    // Now mark all pending queries (1..7) available and verify Collect() drains them in order.
    g_mock.items.clear();
    g_mock.queriesAvailable = true;
    g_mock.defaultQueryTimestamp = 814300000000ULL;
    zeroCtx.Collect();

    std::vector<uint16_t> drainedIds;
    for( const auto& it : g_mock.items )
    {
        if( it.hdr.type == tracy::QueueType::GpuTime ) drainedIds.push_back( it.gpuTime.queryId );
    }
    CHECK( drainedIds.size() == 7 );
    for( uint16_t i = 0; i < 7; i++ ) CHECK( drainedIds[i] == i + 1 );

    // Nonzero getter path during Recalibrate(): must not issue queries.
    g_mock.Reset();
    g_mock.getterTimestamp = 501050000000LL;
    nonzeroCtx.Collect();
    CHECK( g_mock.getterCalls == 1 );
    CHECK( g_mock.queryCounterCalls == 0 );
    CHECK( g_mock.getResultCalls == 0 );
    const auto* nzCal = FindSingleItem( tracy::QueueType::GpuCalibration );
    CHECK( nzCal != nullptr );
    CHECK( nzCal->gpuCalibration.gpuTime == 501050000000LL );
    CHECK( nzCal->gpuCalibration.cpuDelta > 0 );

    // All-zero getter and queries during Recalibrate(): must not emit invalid calibration.
    g_mock.Reset();
    g_mock.getterTimestamp = 0;
    g_mock.defaultQueryTimestamp = 0;
    failingCtx.Collect();
    CHECK( g_mock.getterCalls == 1 );
    CHECK( g_mock.queryCounterCalls == 8 );
    CHECK( FindSingleItem( tracy::QueueType::GpuCalibration ) == nullptr );
}
#endif

} // namespace

int main()
{
#ifdef TRACY_MANUAL_LIFETIME
    tracy::StartupProfiler();
#endif

    TestNonzeroGetterPath();
    TestZeroGetterFallbackShortestBracket();
    TestZeroGetterAllQueriesZero();
#if !defined TRACY_ON_DEMAND && defined TRACY_OPENGL_AUTO_CALIBRATION
    TestRecalibrateZeroAndNonzeroPaths();
#endif

#ifdef TRACY_MANUAL_LIFETIME
    tracy::ShutdownProfiler();
#endif
    return 0;
}
