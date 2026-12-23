#pragma once


#ifdef _WIN32

// sysinfoapi.h is not standalone: it needs windows.h's base types (DWORD, WORD...)
// first. NOMINMAX keeps windows.h's min/max macros away from std::min / std::max in
// whatever includes this header.
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <sysinfoapi.h>

#else // POSIX

#include <unistd.h>

#endif


struct MachineInfo
{
	// Half the logical processors (SMT siblings count), at least 1: how many
	// threads a decode may use, leaving the rest to the UI and the system.
	unsigned decodeThreads = 1;
};



inline void getMachineInfo(MachineInfo& fields){
	unsigned logicalThreads = 1;
#ifdef _WIN32

	// Across every processor group: GetSystemInfo's dwNumberOfProcessors only sees
	// the calling thread's group, so it stops at 64 on bigger machines.
	const DWORD count = GetActiveProcessorCount(ALL_PROCESSOR_GROUPS);
	if (count > 0) logicalThreads = static_cast<unsigned>(count);

#else // POSIX

	// Processors currently online (Linux, macOS, the BSDs); -1 when unknown.
	const long count = sysconf(_SC_NPROCESSORS_ONLN);
	if (count > 0) logicalThreads = static_cast<unsigned>(count);

#endif
	fields.decodeThreads = logicalThreads > 1 ? logicalThreads / 2 : 1;
}
