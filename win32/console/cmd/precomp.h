#ifndef __CMD_PRECOMP_H
#define __CMD_PRECOMP_H

#ifdef _MSC_VER
#pragma warning(disable : 4103) /* use #pragma pack to change alignment */
#undef _CRT_SECURE_NO_DEPRECATE
#define _CRT_SECURE_NO_DEPRECATE
#endif /*_MSC_VER */

#include <stdio.h>
#include <stdarg.h>
#include <stdlib.h>
#include <tchar.h>
#include <nt.h>

#define WIN32_NO_STATUS
#include <windef.h>
#include <winbase.h>
#include <winnls.h>
#include <winreg.h>
#include <winuser.h>
#include <wincon.h>

#include <strsafe.h>

#include <conutils.h>

#include "resource.h"

#include "cmd.h"
#include "config.h"
#include "batch.h"

#define TRACE(...) INFO_(DEFAULT, __VA_ARGS__)
#define FIXME(...) WARN_(DEFAULT, __VA_ARGS__)
#define WARN(...) WARN_(DEFAULT, __VA_ARGS__)
#define ERR(...) ERR_(DEFAULT, __VA_ARGS__)

#endif /* __CMD_PRECOMP_H */
