/*
 * COPYRIGHT:       See COPYING in the top level directory
 * PROJECT:         Neptune OS System Libraries
 * FILE:            win32/base/kernel32/inc/consolep.h
 * PURPOSE:         Console API client definitions
 */

#pragma once

WINAPI BOOLEAN ConDllInitialize(IN ULONG Reason, IN PWSTR SessionDir);

VOID InitConsole(VOID);

VOID ConsoleDevicePath(OUT PWCHAR Buffer, IN ULONG BufferLength, IN PCWSTR Name);

HANDLE TranslateStdHandle(IN HANDLE hHandle);

LPCWSTR IntCheckForConsoleFileName(IN LPCWSTR pszName, IN DWORD dwDesiredAccess);
