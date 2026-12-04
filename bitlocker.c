/*
 * bitloc_support.c
 *
 * BitLocker detection. Compiled in only when BITLOCKER_SUPPORT is
 * defined (see trimcheck.c); uses the Shell property system, so it
 * pulls in SHELL32.dll and PROPSYS.dll.
 */

#include <shlobj.h>

 /* Query the System.Volume.BitLockerProtection property of a drive.
  * Returns 0 and sets *outStatus on success, -1 on failure. */
static INT getBitLockerStatus(WCHAR driveLetter, DWORD *outStatus) {
  /* Hardcoded FMTID/PID fallback in case PSGetPropertyKeyFromName
   * is unavailable on this system. */
  static PROPERTYKEY fallbackKey = { {0x2D15A9A1, 0xA556, 0x4189,{0x91, 0xAD, 0x02, 0x74, 0x58, 0xF1, 0x1A, 0x07}}, 1717 };
  WCHAR parsingName[3];
  IShellItem2 *pDrive = NULL;
  PROPERTYKEY pKey;
  PROPVARIANT prop;
  HRESULT hr;

  parsingName[0] = driveLetter;
  parsingName[1] = L':';
  parsingName[2] = L'\0';

  hr = SHCreateItemFromParsingName(parsingName, NULL, &IID_IShellItem2, (VOID **)&pDrive);
  if (FAILED(hr)) return -1;

  hr = PSGetPropertyKeyFromName(L"System.Volume.BitLockerProtection", &pKey);
  if (FAILED(hr)) pKey = fallbackKey;

  PropVariantInit(&prop);
  hr = pDrive->lpVtbl->GetProperty(pDrive, &pKey, &prop);
  pDrive->lpVtbl->Release(pDrive);
  if (FAILED(hr)) return -1;

  switch (prop.vt) {
    case VT_UI4: case VT_I4: *outStatus = prop.ulVal; break;
    case VT_UI8:             *outStatus = (DWORD)prop.uhVal.QuadPart; break;
    default:
      PropVariantClear(&prop);
      return -1;
  }
  PropVariantClear(&prop);
  return 0;
}

/* Check BitLocker before running the test. Statuses 1 (fully
 * encrypted), 3 (encryption in progress) and 5 (suspended, but data
 * still encrypted) block the test: reading raw volume data is
 * meaningless on an encrypted volume. Returns FALSE if the test
 * must not run. */
static BOOL bitLockerGate(VOID) {
  WCHAR pathBuf[4096];
  WCHAR drive[16];
  HRESULT hrCom;
  DWORD bitLockerStatus;

  hrCom = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
  if (!SUCCEEDED(hrCom)) return TRUE;
  absolutePath(DATAFILENAME, pathBuf, 4096);
  driveName(pathBuf, drive, 16);
  if (getBitLockerStatus(drive[0], &bitLockerStatus) == 0) {
    if (bitLockerStatus == 1 || bitLockerStatus == 3 || bitLockerStatus == 5) {
      CoUninitialize();
      diefmt(L"Drive %s is encrypted with BitLocker. Thetest reads raw volume data, which is meaningless on anencrypted volume. Disable BitLocker(suspend is not enough - status 5 still means data is encrypted), then rerun this test.", drive);
    }
    wprintf(L"Drive %s is not encrypted with BitLocker.\n", drive);
  } else {
    CoUninitialize();
    diefmt(L"Could not query BitLocker status, continuing anyway.");
  }
  CoUninitialize();
  return TRUE;
}