#ifndef __TRACYALIGN_HPP__
#define __TRACYALIGN_HPP__

#include <string.h>
#include <type_traits>

#include "TracyForceInline.hpp"

#if defined _MSC_VER && !defined _M_IX86
#  define TracyUnaligned __unaligned
#else
#  define TracyUnaligned
#endif

namespace tracy
{

template<typename T>
tracy_force_inline T MemRead( const TracyUnaligned T* ptr )
{
    static_assert( std::is_trivially_copyable<T>::value );
    T val;
    memcpy( &val, (const void*)ptr, sizeof( T ) );
    return val;
}

template<typename T, typename U>
tracy_force_inline void MemWrite( TracyUnaligned T* ptr, U val )
{
    static_assert( std::is_same<T, U>::value, "MemWrite type mismatch" );
    memcpy( (void*)ptr, &val, sizeof( T ) );
}

}

#endif
