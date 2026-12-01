/*
 * PROJECT:     ReactOS Console Utilities Library
 * LICENSE:     GPL-2.0+ (https://spdx.org/licenses/GPL-2.0+)
 * PURPOSE:     Base set of functions for loading string resources
 *              and message strings, and handle type identification.
 * COPYRIGHT:   Copyright 2017-2021 ReactOS Team
 *              Copyright 2017-2021 Hermes Belusca-Maito
 */

/**
 * @file    utils.h
 * @ingroup ConUtils
 *
 * @brief   General-purpose utility functions (wrappers around
 *          or reimplementations of Win32 APIs).
 **/

#ifndef __UTILS_H__
#define __UTILS_H__

#pragma once

#include <windef.h>

WINAPI INT K32LoadStringExW(IN HINSTANCE hInstance OPTIONAL, IN UINT uID,
			    IN LANGID LanguageId, OUT LPWSTR lpBuffer, IN INT nBufferMax);

WINAPI INT K32LoadStringW(IN HINSTANCE hInstance OPTIONAL, IN UINT uID,
			  OUT LPWSTR lpBuffer, IN INT nBufferMax);

/* Override LoadString */
#ifdef LoadString
#undef LoadString
#endif
#define LoadStringW K32LoadStringW
#define LoadString  LoadStringW

WINAPI DWORD FormatMessageSafeW(IN DWORD dwFlags, IN LPCVOID lpSource OPTIONAL,
				IN DWORD dwMessageId, IN DWORD dwLanguageId,
				OUT LPWSTR lpBuffer, IN DWORD nSize,
				IN va_list *Arguments OPTIONAL);

LANGID ConSetThreadUILanguage(IN LANGID LangId OPTIONAL);

BOOL IsTTYHandle(IN HANDLE hHandle);

BOOL IsConsoleHandle(IN HANDLE hHandle);

#endif /* __UTILS_H__ */

/* EOF */
