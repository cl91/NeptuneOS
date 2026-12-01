/*
 * PROJECT:     ReactOS Console Utilities Library
 * LICENSE:     GPL-2.0+ (https://spdx.org/licenses/GPL-2.0+)
 * PURPOSE:     Provides basic abstraction wrappers around CRT streams or
 *              Win32 console API I/O functions, to deal with i18n + Unicode
 *              related problems.
 * COPYRIGHT:   Copyright 2017-2018 ReactOS Team
 *              Copyright 2017-2018 Hermes Belusca-Maito
 */

/**
 * @file    stream.c
 * @ingroup ConUtils
 *
 * @brief   Console I/O streams
 **/

#include <windef.h>
#include <winbase.h>
#include <wincon.h> // Console APIs (only if kernel32 support included)
#include <winnls.h>
#include <strsafe.h>

#include "conutils.h"
#include "stream.h"
#include "stream_private.h"

/*
 * Standard console streams, initialized by
 * calls to ConStreamInit/ConInitStdStreams.
 */
CON_STREAM csStdIn;
CON_STREAM csStdOut;
CON_STREAM csStdErr;

/*
 * We set Stream->CodePage to INVALID_CP (== -1) to signal that the code page
 * is either not assigned (if the mode is Binary, WideText, or UTF16Text), or
 * is not cached (if the mode is AnsiText). In this latter case the code page
 * is resolved inside ConWrite. Finally, if the mode is UTF8Text, the code page
 * cache is always set to CP_UTF8.
 * The code page cache can be reset by an explicit call to CON_STREAM_SET_MODE
 * (i.e. by calling ConStreamSetMode, or by reinitializing the stream with
 * ConStreamInit(Ex)).
 *
 * NOTE: the reserved values are: 0 (CP_ACP), 1 (CP_OEMCP), 2 (CP_MACCP),
 * 3 (CP_THREAD_ACP), 42 (CP_SYMBOL), 65000 (CP_UTF7) and 65001 (CP_UTF8).
 */
#define CON_STREAM_SET_MODE(Stream, Mode, CacheCodePage)                      \
    do {                                                                      \
	(Stream)->Mode = (Mode);                                              \
                                                                              \
	if ((Mode) == AnsiText)                                               \
	    (Stream)->CodePage = CacheCodePage; /* Possibly assigned */       \
	else if ((Mode) == UTF8Text)                                          \
	    (Stream)->CodePage = CP_UTF8; /* Fixed */                         \
	else /* Mode == Binary, WideText, UTF16Text */                        \
	    (Stream)->CodePage = INVALID_CP; /* Not assigned (meaningless) */ \
    } while (0)

BOOL ConStreamInitEx(OUT PCON_STREAM Stream, IN PVOID Handle, IN CON_STREAM_MODE Mode,
		     IN UINT CacheCodePage OPTIONAL,
		     // IN  CON_READ_FUNC ReadFunc OPTIONAL,
		     IN CON_WRITE_FUNC WriteFunc OPTIONAL)
{
    /* Parameters validation */
    if (!Stream || !Handle || (Mode > UTF8Text))
	return FALSE;

    if ((HANDLE)Handle == INVALID_HANDLE_VALUE)
	return FALSE;

    /*
     * As the user calls us by giving us an existing handle to attach on,
     * it is not our duty to close it if we are called again. The user
     * is responsible for having opened those handles, and is responsible
     * for closing them!
     */
    /* Initialize the stream critical section if not already done */
    if (!Stream->IsInitialized) {
	InitializeCriticalSection /*AndSpinCount*/ (&Stream->Lock /* , 4000 */);
	Stream->IsInitialized = TRUE;
    }

    Stream->hHandle = (HANDLE)Handle;
    Stream->IsConsole = IsConsoleHandle(Stream->hHandle);

    /* Set the correct file translation mode */
    CON_STREAM_SET_MODE(Stream, Mode, CacheCodePage);

    /* Use the default 'ConWrite' helper if nothing is specified */
    Stream->WriteFunc = (WriteFunc ? WriteFunc : ConWrite);

    return TRUE;
}

BOOL ConStreamInit(OUT PCON_STREAM Stream, IN PVOID Handle, IN CON_STREAM_MODE Mode,
		   IN UINT CacheCodePage OPTIONAL)
{
    return ConStreamInitEx(Stream, Handle, Mode, CacheCodePage, ConWrite);
}

BOOL ConStreamSetMode(IN PCON_STREAM Stream, IN CON_STREAM_MODE Mode,
		      IN UINT CacheCodePage OPTIONAL)
{
    /* Parameters validation */
    if (!Stream || (Mode > UTF8Text))
	return FALSE;

    /* Set the correct file translation mode */
    CON_STREAM_SET_MODE(Stream, Mode, CacheCodePage);
    return TRUE;
}

BOOL ConStreamSetCacheCodePage(IN PCON_STREAM Stream, IN UINT CacheCodePage)
{
    CON_STREAM_MODE Mode;

    /* Parameters validation */
    if (!Stream)
	return FALSE;

    /*
     * Keep the original stream mode but set the correct file code page
     * (will be reset only if Mode == AnsiText).
     */
    Mode = Stream->Mode;
    CON_STREAM_SET_MODE(Stream, Mode, CacheCodePage);
    return TRUE;
}

HANDLE ConStreamGetOSHandle(IN PCON_STREAM Stream)
{
    /* Parameters validation */
    if (!Stream)
	return INVALID_HANDLE_VALUE;

    return Stream->hHandle;
}

BOOL ConStreamSetOSHandle(IN PCON_STREAM Stream, IN HANDLE Handle)
{
    /* Parameters validation */
    if (!Stream)
	return FALSE;

    /* Flush the stream and reset its handle */
    if (Stream->hHandle != INVALID_HANDLE_VALUE)
	FlushFileBuffers(Stream->hHandle);

    Stream->hHandle = Handle;
    Stream->IsConsole = IsConsoleHandle(Stream->hHandle);

    // NOTE: Mode reset??

    return TRUE;
}

/* EOF */
