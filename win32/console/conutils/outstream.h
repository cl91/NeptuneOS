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
 * @file    outstream.h
 * @ingroup ConUtils
 *
 * @brief   Console I/O utility API -- Output
 **/

#ifndef __OUTSTREAM_H__
#define __OUTSTREAM_H__

#pragma once

#include <windef.h>

// Shadow type, implementation-specific
typedef struct _CON_STREAM CON_STREAM, *PCON_STREAM;

typedef INT(WINAPI *CON_WRITE_FUNC)(IN PCON_STREAM Stream, IN PCTCH szStr, IN DWORD len);

INT WINAPI ConWrite(IN PCON_STREAM Stream, IN PCTCH szStr, IN DWORD len);

INT ConStreamWrite(IN PCON_STREAM Stream, IN PCTCH szStr, IN DWORD len);

INT ConPuts(IN PCON_STREAM Stream, IN PCWSTR szStr);

INT ConPrintfV(IN PCON_STREAM Stream, IN PCWSTR szStr, IN va_list args);

INT ConPrintf(IN PCON_STREAM Stream, IN PCWSTR szStr, ...);

INT ConResPutsEx(IN PCON_STREAM Stream, IN HINSTANCE hInstance OPTIONAL, IN UINT uID,
		 IN LANGID LanguageId);

INT ConResPuts(IN PCON_STREAM Stream, IN UINT uID);

INT ConResPrintfExV(IN PCON_STREAM Stream, IN HINSTANCE hInstance OPTIONAL, IN UINT uID,
		    IN LANGID LanguageId, IN va_list args);

INT ConResPrintfV(IN PCON_STREAM Stream, IN UINT uID, IN va_list args);

INT ConResPrintfEx(IN PCON_STREAM Stream, IN HINSTANCE hInstance OPTIONAL, IN UINT uID,
		   IN UINT LanguageId, ...);

INT ConResPrintf(IN PCON_STREAM Stream, IN UINT uID, ...);

INT ConMsgPuts(IN PCON_STREAM Stream, IN DWORD dwFlags, IN LPCVOID lpSource OPTIONAL,
	       IN DWORD dwMessageId, IN DWORD dwLanguageId);

INT ConMsgPrintf2V(IN PCON_STREAM Stream, IN DWORD dwFlags, IN LPCVOID lpSource OPTIONAL,
		   IN DWORD dwMessageId, IN DWORD dwLanguageId, IN va_list args);

INT ConMsgPrintfV(IN PCON_STREAM Stream, IN DWORD dwFlags, IN LPCVOID lpSource OPTIONAL,
		  IN DWORD dwMessageId, IN DWORD dwLanguageId,
		  IN va_list *Arguments OPTIONAL);

INT ConMsgPrintf(IN PCON_STREAM Stream, IN DWORD dwFlags, IN LPCVOID lpSource OPTIONAL,
		 IN DWORD dwMessageId, IN DWORD dwLanguageId, ...);

INT ConResMsgPrintfExV(IN PCON_STREAM Stream, IN HINSTANCE hInstance OPTIONAL,
		       IN DWORD dwFlags, IN UINT uID, IN LANGID LanguageId,
		       IN va_list *Arguments OPTIONAL);

INT ConResMsgPrintfV(IN PCON_STREAM Stream, IN DWORD dwFlags, IN UINT uID,
		     IN va_list *Arguments OPTIONAL);

INT ConResMsgPrintfEx(IN PCON_STREAM Stream, IN HINSTANCE hInstance OPTIONAL,
		      IN DWORD dwFlags, IN UINT uID, IN UINT LanguageId, ...);

INT ConResMsgPrintf(IN PCON_STREAM Stream, IN DWORD dwFlags, IN UINT uID, ...);

VOID ConClearLine(IN PCON_STREAM Stream);

#endif /* __OUTSTREAM_H__ */

/* EOF */
