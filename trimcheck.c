/*
 * trimcheck.c
 *
 * A port of trimcheck.d to C.
 *
 * License: Mozilla Public License 2.0 (same as the original).
 * Original: Vladimir Panteleev <vladimir@thecybershadow.net>
 */

#define WIN32_LEAN_AND_MEAN
#define _CRT_SECURE_NO_WARNINGS
#define WINVER 0x0601

#define BEHAVIOR_DETECTION

#ifndef UNICODE
#define UNICODE
#endif
#ifdef UNICODE
#define _UNICODE
#endif

#include"trimcheck.h"

 /* Print a string in the given console color, then restore the old one. */
static VOID wprintColor(const WORD attr, const WCHAR *fmt, ...) {
  const HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
  CONSOLE_SCREEN_BUFFER_INFO info;
  WORD old = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;
  va_list args;

  if (GetConsoleScreenBufferInfo(h, &info))
    old = info.wAttributes;
  SetConsoleTextAttribute(h, attr);
  va_start(args, fmt);
  vwprintf(fmt, args);
  va_end(args);
  SetConsoleTextAttribute(h, old);
}

VOID print_system_message(const WORD attr, const DWORD error_code) {
  WCHAR *message = NULL;
  DWORD result = FormatMessage(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_IGNORE_INSERTS, NULL,
    error_code, MAKELANGID(LANG_ENGLISH, SUBLANG_ENGLISH_US), (LPWSTR)&message, 0, NULL);

  if (result == 0 || message == NULL) {
    wprintColor(COLOR_ERROR, L"System message not found (0x%08X)\n", error_code);
  } else {
    while (result > 0 && (message[result - 1] == L'\r' || message[result - 1] == L'\n')) message[--result] = L'\0';
    if (result > 0) {
      if (attr == COLOR_ERROR)wprintColor(COLOR_ERROR, L"Error code: 0x%08X %ls\n", error_code, message);
      else if (attr == COLOR_INFO)wprintColor(COLOR_INFO, L"  %ls\n", message);
      else wprintColor(attr, L"%ls\n", message);
    } else
      wprintColor(COLOR_ERROR, L"System message not found (0x%08X)\n", error_code);
    LocalFree(message);
    message = NULL;
  }
}

static const CHAR *expectKey(const CHAR *p, const CHAR *key) {
  SIZE_T klen = strlen(key);

  if (*p == '{' || *p == ',') p++;
  if (*p == '"') p++;
  if (strncmp(p, key, klen) == 0) p += klen;
  if (*p == '"') p++;
  if (*p == ':') p++;
  return p;
}

/* Read and discard one line from stdin (pause before exit). */
static VOID readln(VOID) {
  WCHAR line[256];
  fgetws(line, 256, stdin);
}

#ifdef BEHAVIOR_DETECTION

/* ---------- DRAT / DZAT / DLFEAT detection ----------  */

static const WCHAR *behaviorName(const TRIMREAD behavior) {
  switch (behavior) {
    case TRB_NONTRIM: return L"drive not reported";
    case TRB_DRAT:    return L"deterministic read after TRIM ";
    case TRB_DZAT:    return L"deterministic 0x00 after TRIM";
    default:          return L"unknown";
  }
}

static TRIMREAD CheckProtocolType(const HANDLE hVolume, const BOOL nvme) {
  TRIMREAD behavior = TRB_UNKNOWN;
  BYTE *outBuf;
  DWORD dwBuf;

  if (nvme) dwBuf = sizeof(TC_PROTO_DESC) + SIZE_NVME_DATA;
  else dwBuf = sizeof(TC_PROTO_DESC) + SIZE_ATA_DATA;
  outBuf = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, dwBuf);
  if (outBuf) {
    TC_QUERY query;
    DWORD dwRet;
    memset(&query, 0, sizeof(TC_QUERY));
    query.PropertyId = StorageAdapterProtocolSpecificProperty;
    query.QueryType = PropertyStandardQuery;
    query.AdditionalParameters.ProtocolDataOffset = sizeof(STORAGE_PROTOCOL_SPECIFIC_DATA);
    if (nvme) {
      query.AdditionalParameters.ProtocolType = ProtocolTypeNvme;
      query.AdditionalParameters.DataType = NVMeDataTypeIdentify;
      query.AdditionalParameters.ProtocolDataRequestValue = NVME_IDENTIFY_CNS_SPECIFIC_NAMESPACE;
      query.AdditionalParameters.ProtocolDataRequestSubValue = NVME_NAMESPACE_ALL;
      query.AdditionalParameters.ProtocolDataLength = SIZE_NVME_DATA;
    } else {
      query.AdditionalParameters.ProtocolType = ProtocolTypeAta;
      query.AdditionalParameters.DataType = AtaDataTypeIdentify;
      query.AdditionalParameters.ProtocolDataLength = SIZE_ATA_DATA;
    }
    if (DeviceIoControl(hVolume, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(TC_QUERY), outBuf, dwBuf, &dwRet, NULL)) {
      if (dwRet > sizeof(TC_PROTO_DESC)) {
        const BYTE *id = outBuf + sizeof(TC_PROTO_DESC);
        if (nvme) {
          /* DLFEAT (byte 33), bits 2:0 NVMe spec Identify Namespace */
          if ((id[33] & 0x07) == 0x00) behavior = TRB_NONTRIM; /* TRIM supported */
          if ((id[33] & 0x07) == 0x01) behavior = TRB_DZAT;    /* DZAT */
          if ((id[33] & 0x07) == 0x02) behavior = TRB_DRAT;    /* DRAT */
          /*static const BYTE dl2trb[3] = { TRB_NONTRIM, TRB_DZAT, TRB_DRAT };
          behavior = dl2trb[id[33] & 0x07];*/
        } else {
          if (id[338] & 0x01) {                            /* word 169 bit 0: byte 338, mask 0x01 : TRIM supported */
            if (id[138] & 0x20)  behavior      = TRB_DZAT; /* word 69 bit 5 : byte 138, mask 0x20 : DZAT */
            else if (id[139] & 0x40)  behavior = TRB_DRAT; /* word 69 bit 14: byte 139, mask 0x40 : DRAT */
          } else behavior = TRB_NONTRIM;
        }
      } else print_system_message(COLOR_ERROR, ERROR_INSUFFICIENT_BUFFER);
    } else print_system_message(COLOR_ERROR, GetLastError());
    HeapFree(GetProcessHeap(), 0, outBuf);
    outBuf = NULL;
  } else print_system_message(COLOR_ERROR, GetLastError());
  return behavior;
}

static VOID QueryTrimReadBehavior(const HANDLE hVolume, TRIMREAD *behavior) {
  STORAGE_PROPERTY_QUERY query;
  DWORD dwBuf;
  BYTE out[512];

  *behavior = TRB_UNKNOWN;
  query.PropertyId = StorageDeviceProperty;
  query.QueryType = PropertyStandardQuery;
  if (DeviceIoControl(hVolume, IOCTL_STORAGE_QUERY_PROPERTY, &query, sizeof(query), out, sizeof(out), &dwBuf, NULL)) {
    if (dwBuf > sizeof(STORAGE_DEVICE_DESCRIPTOR)) {
      const DWORD bus = out[FIELD_OFFSET(STORAGE_DEVICE_DESCRIPTOR, BusType)];
      if (bus == BusTypeNvme) *behavior = CheckProtocolType(hVolume, TRUE);
      if (bus == BusTypeAta || bus == BusTypeSata) *behavior = CheckProtocolType(hVolume, FALSE);
    } else print_system_message(COLOR_ERROR, ERROR_INSUFFICIENT_BUFFER);
  } else print_system_message(COLOR_ERROR, GetLastError());

  wprintColor(COLOR_INFO, L"  Behavior: %s\n", behaviorName(*behavior));
}

#endif

#include <shlobj.h>
#include "propvarutil.h"


/* Check BitLocker before running the test. Statuses 1 (fully
 * encrypted), 3 (encryption in progress) and 5 (suspended, but data
 * still encrypted) block the test: reading raw volume data is
 * meaningless on an encrypted volume. Returns FALSE if the test
 * must not run. */
static BOOL QueryingVolumeStatus(const WCHAR *drive) {
  WCHAR drivePathBS[MAX_PATH], fsName[MAX_PATH];
  BOOL bResult = FALSE;

  _snwprintf_s(drivePathBS, MAX_PATH, MAX_PATH, L"%s\\", drive);

  /* Validate filesystem type: this test is strictly NTFS-specific. */
  if (GetVolumeInformation(drivePathBS, NULL, 0, NULL, NULL, NULL, fsName, sizeof(fsName))) {
    if (wcsncmp(fsName, L"NTFS", MAX_PATH) == 0) {
      HRESULT hr;

      hr = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
      if (SUCCEEDED(hr)) {
        IShellItem2 *pDrive = NULL;

        hr = SHCreateItemFromParsingName(drive, NULL, &IID_IShellItem2, (VOID **)&pDrive);
        if (SUCCEEDED(hr)) {
          static const PROPERTYKEY pKey = { {0x2D15A9A1, 0xA556, 0x4189, {0x91, 0xAD, 0x02, 0x74, 0x58, 0xF1, 0x1A, 0x07}}, 1717 };
          PROPVARIANT prop;

          memset(&prop, 0, sizeof(PROPVARIANT));
          hr = pDrive->lpVtbl->GetProperty(pDrive, &pKey, &prop);
          if (SUCCEEDED(hr)) {
            DWORD status = 0;
            if (prop.vt == VT_I4) status = (DWORD)prop.lVal;
            if (status != 1 && status != 3 && status != 5) {
              print_system_message(COLOR_INFO, (DWORD)FVE_E_NOT_ENCRYPTED);
              bResult = TRUE;
            } else hr = FVE_E_LOCKED_VOLUME;
            PropVariantClear(&prop);
          }
          pDrive->lpVtbl->Release(pDrive);
          pDrive = NULL;
        } else print_system_message(COLOR_ERROR, (DWORD)hr);
        CoUninitialize();
      } else print_system_message(COLOR_ERROR, (DWORD)hr);

      if (hr == FVE_E_LOCKED_VOLUME)
        print_system_message(COLOR_ERROR, (DWORD)FVE_E_LOCKED_VOLUME);
      else if (hr != S_OK) {
        wprintColor(COLOR_INFO, L"  Could not query BitLocker status, continuing anyway.\n");
        bResult = TRUE;
      }
    } else print_system_message(COLOR_ERROR, ERROR_NOT_SUPPORTED);
  } else print_system_message(COLOR_ERROR, GetLastError());
  return bResult;
}

static BOOL QueryingFileAttributes(const HANDLE hFile) {
  BOOL bResult = FALSE;
  USHORT fmt = COMPRESSION_FORMAT_NONE;
  DWORD dwRet;
  BY_HANDLE_FILE_INFORMATION info;

  /* Disable compression based on folder inheritance (this is not critical). */
  DeviceIoControl(hFile, FSCTL_SET_COMPRESSION, &fmt, sizeof(fmt), NULL, 0, &dwRet, NULL);

  if (GetFileInformationByHandle(hFile, &info)) {
    if (!(info.dwFileAttributes & (FILE_ATTRIBUTE_ENCRYPTED | FILE_ATTRIBUTE_COMPRESSED))) {
      wprintColor(COLOR_INFO, L"  The file has neither the encrypted nor the compressed attribute\n");
      bResult = TRUE;
    } else wprintColor(COLOR_ERROR, L"The file has encryption or compression attributes.\n");
  } else print_system_message(COLOR_ERROR, GetLastError());

  return bResult;
}

/* Collect NTFS-specific volume information required for the test. */
static VOID QueryingVolumeInformation(const HANDLE hVolume, NTFS_VOLUME_DATA_BUFFER *vdf) {
  DWORD dwRet;

  /* Retrieve NTFS volume data via FSCTL_GET_NTFS_VOLUME_DATA. */
  if (DeviceIoControl(hVolume, FSCTL_GET_NTFS_VOLUME_DATA, NULL, 0, vdf, sizeof(NTFS_VOLUME_DATA_BUFFER) + sizeof(LOCALNEVD), &dwRet, NULL)) {
    if (dwRet >= sizeof(NTFS_VOLUME_DATA_BUFFER)) {
      /* Basic data: print only if the driver actually returned the full base structure. */
      wprintColor(COLOR_INFO, L"  has %lu bytes per sector, and %lu bytes per cluster.\n", vdf->BytesPerSector, vdf->BytesPerCluster);
      wprintColor(COLOR_INFO, L"  %lld out of %lld clusters are free.\n", vdf->FreeClusters.QuadPart, vdf->TotalClusters.QuadPart);
      /* Extended data */
      if (dwRet > sizeof(NTFS_VOLUME_DATA_BUFFER)) {
        const LOCALNEVD *ext = (PLOCALNEVD)(sizeof(NTFS_VOLUME_DATA_BUFFER) + (BYTE *)vdf);
        DWORD cbExt;
        /* Defensive: never trust ByteCount beyond what the driver returned. */
        cbExt = ext->ByteCount;
        if (cbExt > dwRet - sizeof(NTFS_VOLUME_DATA_BUFFER)) cbExt = (DWORD)(dwRet - sizeof(NTFS_VOLUME_DATA_BUFFER));
        /* NTFS version */
        if (cbExt >= FIELD_OFFSET(LOCALNEVD, BytesPerPhysicalSector)) {
          wprintColor(COLOR_INFO, L"  NTFS version %hu.%hu\n", ext->MajorVersion, ext->MinorVersion);
          /* Physical sector size + LFS */
          if (cbExt >= FIELD_OFFSET(LOCALNEVD, MaxDeviceTrimExtentCount)) {
            wprintColor(COLOR_INFO, L"  NTFS-reported physical sector size: %lu bytes\n", ext->BytesPerPhysicalSector);
            wprintColor(COLOR_INFO, L"  LFS %hu.%hu\n", ext->LfsMajorVersion, ext->LfsMinorVersion);
            /* TRIM limits */
            if (cbExt >= sizeof(LOCALNEVD)) wprintColor(COLOR_INFO, L"  TRIM limits: device %lu extents %lu bytes, volume %lu extents %lu bytes\n", ext->MaxDeviceTrimExtentCount, ext->MaxDeviceTrimByteCount, ext->MaxVolumeTrimExtentCount, ext->MaxVolumeTrimByteCount);
            else wprintColor(COLOR_ERROR, L"Extended NTFS information is unavailable\n");
          } else wprintColor(COLOR_ERROR, L"Extended NTFS information is unavailable\n");
        } else wprintColor(COLOR_ERROR, L"Extended NTFS information is unavailable\n");
      } else wprintColor(COLOR_ERROR, L"Extended NTFS information is unavailable\n");
    } else print_system_message(COLOR_ERROR, ERROR_INSUFFICIENT_BUFFER);
  } else print_system_message(COLOR_ERROR, GetLastError());
}

/* Get the test file path in four forms (DOS, GUID, NT device,
* drive-relative). All must describe the same underlying file;
* consistency is checked below (including the reparse-point
* guard). */
static BOOL QueryingFilePaths(const HANDLE hFile, const WCHAR *drive) {
  BOOL bResult = FALSE;
  WCHAR pathBuf[4096];
  const DWORD kinds[4] = { VOLUME_NAME_DOS, VOLUME_NAME_GUID, VOLUME_NAME_NT, VOLUME_NAME_NONE };

  DWORD len = GetFinalPathNameByHandle(hFile, pathBuf, 4096, kinds[3] | FILE_NAME_NORMALIZED);
  if (len) {
    if (len > 0 && len < 4096) {
      WCHAR *none = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (len + 1) * sizeof(WCHAR));
      if (none) {
        INT i;
        const WCHAR *labels[4] = { L"DOS ", L"GUID", L"NT  ", L"NONE" };

        wcscpy(none, pathBuf);
        for (i = 0; i < 3; i++) {
          const  DWORD len = GetFinalPathNameByHandle(hFile, pathBuf, 4096, kinds[i] | FILE_NAME_NORMALIZED);
          if (len) {
            if (len == 0 || len >= 4096) {
              print_system_message(COLOR_ERROR, ERROR_BAD_PATHNAME);
              break;
            }
          } else {
            print_system_message(COLOR_ERROR, GetLastError());
            break;
          }
          if (i == 0 && pathBuf[4] != drive[0]) {
            print_system_message(COLOR_ERROR, ERROR_SYMLINK_NOT_SUPPORTED);
            break;
          }
          if (wcslen(wcsstr(pathBuf, none)) != wcslen(none)) {
            print_system_message(COLOR_ERROR, ERROR_PATH_NOT_FOUND);
            break;
          }
          wprintColor(COLOR_INFO, L"  %s : %s\n", labels[i], pathBuf);
          if (i == 2) {
            wprintColor(COLOR_INFO, L"  %s : %s\n", labels[3], none);
            bResult = TRUE;
          }
        }
        HeapFree(GetProcessHeap(), 0, none);
        none = NULL;
      } else print_system_message(COLOR_ERROR, GetLastError());
    } else print_system_message(COLOR_ERROR, ERROR_BAD_PATHNAME);
  } else print_system_message(COLOR_ERROR, GetLastError());
  return bResult;
}

static BOOL QueryingExtentInformation(const DWORD dwFileSize, const HANDLE hFile, const NTFS_VOLUME_DATA_BUFFER *vdf, const DWORD dwRndSize, LONGLONG *offset, const WCHAR *drive) {
  RETRIEVAL_POINTERS_BUFFER *rpb;
  BOOL bResult = FALSE;

  rpb = (RETRIEVAL_POINTERS_BUFFER *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(RETRIEVAL_POINTERS_BUFFER) + (dwFileSize / vdf->BytesPerCluster) * sizeof(rpb->Extents));
  if (rpb) {
    DWORD dwRet;
    STARTING_VCN_INPUT_BUFFER startingVCN;

    startingVCN.StartingVcn.QuadPart = 0;
    if (DeviceIoControl(hFile, FSCTL_GET_RETRIEVAL_POINTERS, &startingVCN, sizeof(STARTING_VCN_INPUT_BUFFER), rpb,
      sizeof(RETRIEVAL_POINTERS_BUFFER) + (dwFileSize / vdf->BytesPerCluster) * sizeof(rpb->Extents), &dwRet, NULL)) {
      LONGLONG currentVCN, dataLCN;
      DWORD i;

      const LONGLONG  dataStartVCN = (LONGLONG)PADDINGSIZE / vdf->BytesPerCluster;
      const LONGLONG  dataEndVCN = dataStartVCN + dwRndSize / vdf->BytesPerCluster;
      wprintColor(COLOR_INFO, L"  Data is located at Virtual Cluster Numbers %lld-%lld within file.\n", dataStartVCN, dataEndVCN - 1);
      /* Walk the extents: translate file VCNs (virtual cluster numbers,
       * positions inside the file) to LCNs (logical cluster numbers,
       * positions on the volume). The extent covering the data block
       * yields its LCN; the physical byte offset of the data is
       * dataLCN * BytesPerCluster. */
      wprintf(L"Querying file physical location...\n");
      dataLCN = -1;
      currentVCN = rpb->StartingVcn.QuadPart;
      wprintColor(COLOR_INFO, L"  %s has %lu extent(s):\n", DATAFILENAME, rpb->ExtentCount);
      for (i = 0; i < rpb->ExtentCount; i++) {
        LONGLONG startVCN = currentVCN;
        LONGLONG endVCN = rpb->Extents[i].NextVcn.QuadPart;

        if (startVCN == endVCN - 1)
          wprintColor(COLOR_INFO, L"  Extent %lu: Virtual cluster %lld is located at LCN %lld\n", i, startVCN, rpb->Extents[i].Lcn.QuadPart);
        else
          wprintColor(COLOR_INFO, L"  Extent %lu: Virtual clusters %lld-%lld are located at LCN %lld\n", i, startVCN, endVCN - 1, rpb->Extents[i].Lcn.QuadPart);
        if (rpb->Extents[i].Lcn.QuadPart < 0) {
          print_system_message(COLOR_ERROR, ERROR_VOLMGR_NUMBER_OF_EXTENTS_INVALID);
          break;
        }
        if (startVCN <= dataStartVCN && endVCN >= dataEndVCN) {
          wprintColor(COLOR_SUCCESS, L"     >>this is the extent containing our data<<\n");
          dataLCN = rpb->Extents[i].Lcn.QuadPart + (dataStartVCN - startVCN);
        }
        currentVCN = endVCN;
      }
      if ((dataLCN > 0)) {
        /* Physical byte offset of the data block on the volume. */
        *offset = dataLCN * vdf->BytesPerCluster;
        wprintColor(COLOR_INFO, L"  Data starts at offset %lld on %s\n", *offset, drive);
        bResult = TRUE;
      } else print_system_message(COLOR_ERROR, ERROR_VOLMGR_NUMBER_OF_EXTENTS_INVALID);
    } else print_system_message(COLOR_ERROR, GetLastError());
    HeapFree(GetProcessHeap(), 0, rpb);
    rpb = NULL;
  } else print_system_message(COLOR_ERROR, GetLastError());

  return bResult;
}


#ifdef BEHAVIOR_DETECTION
static BOOL SaveJson(const WCHAR *ntDrivePath, const LONGLONG offset, const DWORD dwRndSize, const BYTE *rndBuffer, const TRIMREAD behavior) {
#else
static BOOL SaveJson(const WCHAR * ntDrivePath, const LONGLONG offset, const DWORD dwRndSize, const BYTE * rndBuffer) {
#endif
  BOOL bResult = FALSE;
  HANDLE hsaveJson;

  hsaveJson = CreateFile(SAVEFILENAME, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hsaveJson != INVALID_HANDLE_VALUE) {
    CHAR *hbuf;

    hbuf = (CHAR *)HeapAlloc(GetProcessHeap(), 0, (dwRndSize * 2) + dwRndSize);
    if (hbuf) {
      const WCHAR *p;
      CHAR *h;
      DWORD i;
      DWORD dwRet;
      h = hbuf;
      h += sprintf(h, "{\"ntDrivePath\":\"");
      for (p = ntDrivePath; *p; p++) *h++ = (CHAR)*p;
      h += sprintf(h, "\",\"offset\":%lld,\"rndBuffer\":\"", offset);
      for (i = 0; i < dwRndSize; i++) h += sprintf(h, "%02X", rndBuffer[i]);
    #ifdef BEHAVIOR_DETECTION
      h += sprintf(h, "\",\"behavior\":%d}", (int)behavior);
    #else
      h += sprintf(h, "\"}");
    #endif
      WriteFile(hsaveJson, hbuf, (DWORD)(h - hbuf), &dwRet, NULL);// if else ??????
      HeapFree(GetProcessHeap(), 0, hbuf);
      hbuf = NULL;
      bResult = TRUE;
    } else print_system_message(COLOR_ERROR, GetLastError());
    CloseHandle(hsaveJson);
    hsaveJson = NULL;
  } else print_system_message(COLOR_ERROR, GetLastError());


  return bResult;
}

/* Data block size: 16 KB, raised to the cluster size if needed.
* It must be cluster-aligned and never smaller than the NTFS
* record size, so the data always lands in real clusters and
* never in an MFT entry. Also check that the volume has room
* for the data block plus both paddings. */
#ifdef BEHAVIOR_DETECTION
static BOOL WritingTestFile(const NTFS_VOLUME_DATA_BUFFER *vdf, const HANDLE hFile, const WCHAR *drive, const WCHAR *ntDrivePath, const TRIMREAD behavior) {
#else
static BOOL WritingTestFile(const NTFS_VOLUME_DATA_BUFFER * vdf, const HANDLE hFile, const WCHAR * drive, const WCHAR * ntDrivePath) {
#endif
  BOOL bResult = FALSE;
  DWORD dwRndSize = 16 * 1024;

  if (vdf->BytesPerCluster > dwRndSize) dwRndSize = vdf->BytesPerCluster;
  if (((dwRndSize) & ((dwRndSize)-1)) == 0) {
    if (vdf->FreeClusters.QuadPart * vdf->BytesPerCluster > (LONGLONG)PADDINGSIZE * 2 + dwRndSize) {
      BYTE *rndBuffer;

      wprintf(L"Generating random data block (%lu bytes)...\n", ((dwRndSize)+4095) & ~(DWORD)4095);
      rndBuffer = (BYTE *)VirtualAlloc(NULL, ((dwRndSize)+4095) & ~(DWORD)4095, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
      if (rndBuffer) {
        BYTE *garbageData;
        DWORD i;

        srand((UINT)GetTickCount());
        for (i = 0; i < dwRndSize; i++) rndBuffer[i] = (BYTE)(rand() & 0xFF);
        wprintColor(COLOR_INFO, L"  First 16 bytes: ");
        for (i = 0; i < 16; i++) wprintColor(COLOR_INFO, L"%02X ", rndBuffer[i]);
        wprintf(L"...\n");
        garbageData = (BYTE *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, PADDINGSIZE);
        if (garbageData) {
          DWORD dwFileSize, dwRet;

          wprintf(L"Writing padding (%d bytes)...\n", PADDINGSIZE);
          for (i = 0; i < PADDINGSIZE; i++) garbageData[i] = (BYTE)(rand() & 0xFF);
          WriteFile(hFile, garbageData, PADDINGSIZE, &dwRet, NULL);

          wprintf(L"Writing random data block (%lu bytes)...\n", dwRndSize);
          WriteFile(hFile, rndBuffer, dwRndSize, &dwRet, NULL);

          wprintf(L"Writing padding (%d bytes)...\n", PADDINGSIZE);
          for (i = 0; i < PADDINGSIZE; i++) garbageData[i] = (BYTE)(rand() & 0xFF);
          WriteFile(hFile, garbageData, PADDINGSIZE, &dwRet, NULL);

          wprintf(L"Flushing buffers...\n");
          FlushFileBuffers(hFile);

          wprintf(L"Checking file size...\n");
          dwFileSize = GetFileSize(hFile, NULL);
          if (dwFileSize == PADDINGSIZE * 2 + dwRndSize) {
            LONGLONG offset;

            wprintColor(COLOR_INFO, L"  File size: %lu\n", dwFileSize);
            wprintf(L"Querying file extent information...\n");
            if (QueryingExtentInformation(dwFileSize, hFile, vdf, dwRndSize, &offset, drive)) {
              wprintf(L"Saving continuation data to %s...\n", SAVEFILENAME);
              if (
              #ifdef BEHAVIOR_DETECTION
                SaveJson(ntDrivePath, offset, dwRndSize, rndBuffer, behavior)
              #else
                SaveJson(ntDrivePath, offset, dwRndSize, rndBuffer)
              #endif
                ) {
                bResult = TRUE;
              }
            }
          } else wprintColor(COLOR_ERROR, L"Unexpected file size");
          HeapFree(GetProcessHeap(), 0, garbageData);
          garbageData = NULL;
        } else print_system_message(COLOR_ERROR, GetLastError());
        VirtualFree(rndBuffer, 0, MEM_RELEASE);
        rndBuffer = NULL;
      } else print_system_message(COLOR_ERROR, GetLastError());
    } else print_system_message(COLOR_ERROR, ERROR_DISK_FULL);
  } else wprintColor(COLOR_ERROR, L"Unsupported cluster size %lu.\n", vdf->BytesPerCluster);

  return bResult;
}

static BOOL CheckVolumeData(const BOOL FromJson, const WCHAR *ntDrivePath, const LONGLONG offset, const DWORD dwRndSize, const BYTE *rndBuffer) {
  BOOL bResult = FALSE;
  HANDLE hReadVolume;

  /* Read dwRndSize bytes directly from the volume at the given offset.
     * FILE_FLAG_NO_BUFFERING bypasses the OS cache, so we read what the
     * drive actually returns, not cached data. */
  wprintf(L"Reading raw volume data...\n");
  hReadVolume = CreateFile(ntDrivePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, NULL);
  if (hReadVolume != INVALID_HANDLE_VALUE) {
    LARGE_INTEGER liOffset;

    wprintf(L"Seeking to position %lld...\n", offset);
    liOffset.QuadPart = offset;
    // SetFilePointerEx(hReadVolume, (LARGE_INTEGER){ .QuadPart = offset }, NULL, FILE_BEGIN);
    if (SetFilePointerEx(hReadVolume, liOffset, NULL, FILE_BEGIN)) {
      BYTE *readBuffer;

      wprintf(L"Reading %lu bytes...\n", dwRndSize);
      readBuffer = (BYTE *)VirtualAlloc(NULL, ((dwRndSize)+4095) & ~(DWORD)4095, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
      if (readBuffer) {
        DWORD dwRet;

        if (ReadFile(hReadVolume, readBuffer, dwRndSize, &dwRet, NULL)) {
          if (dwRet == dwRndSize) {
            DWORD i;
            BOOL intact = FALSE;
            BOOL drat = FALSE;
            BOOL dzat = FALSE;

            if (memcmp(readBuffer, rndBuffer, dwRndSize) == 0)  intact = TRUE;  /* TRIM not work*/
            if (!intact) {
              if (readBuffer[0] == 0x00) {
                for (i = 1; i < dwRndSize; i++) if (readBuffer[i] != 0x00) break;
                if (i == dwRndSize) dzat = TRUE;                                /* DZAT confirmed */
              } else {
                for (i = 1; i < dwRndSize; i++) if (readBuffer[0] != readBuffer[i]) break;
                if (i == dwRndSize) drat = TRUE;                                /* simple DRAT confirmed */
              }
            }

            wprintColor(COLOR_INFO, L"  First 16 bytes: ");
            for (i = 0; i < 16; i++) wprintColor(COLOR_INFO, L"%02X ", readBuffer[i]);
            wprintf(L"...\n");

            wprintf(L"\n");
            if (intact) {
              wprintColor(COLOR_ERROR, L"TRIM appears to be NOT working\n");
              wprintf(L"The data has not been changed.\n");
              wprintf(L"Possible causes:\n");
              wprintf(L" - too little delay between the test stages: the TRIM command may not have been processed yet;\n");
              wprintf(L" - an unsupported device;\n");
              wprintf(L" - TRIM is actually not working.\n");
              if (FromJson)
                wprintf(L"You can re-run this program to test again with the same data block, or delete %s.\n", SAVEFILENAME);
            } else if (dzat || drat) {
              wprintColor(COLOR_SUCCESS, L"TRIM appears to be working\n");
              if (dzat)
                wprintColor(COLOR_INFO, L"  Detected behavior DZAT: 0x%02X returned after TRIM.\n", readBuffer[0]);
              if (drat)
                wprintColor(COLOR_INFO, L"  Detected behavior DRAT: 0x%02X returned after TRIM.\n", readBuffer[0]);
              if (FromJson) {
                wprintf(L"Deleting file %s ...\n", SAVEFILENAME);
                DeleteFile(SAVEFILENAME);
              }
            } else if (!intact) {
              wprintColor(COLOR_ERROR, L"The data has been modified, but no known pattern was recognized.\n");
              wprintf(L"Possible causes:\n");
              wprintf(L" - the drive returned a deterministic pattern this program could not recognize;\n");
              wprintf(L" - another program saved data to disk, overwriting the region containing our test data.\n");
              wprintf(L"Re-run this program with less delay between the test stages and avoid other disk activity in between.\n");
              if (FromJson) {
                wprintf(L"Deleting file %s ...\n", SAVEFILENAME);
                DeleteFile(SAVEFILENAME);
              }
            }
          } else print_system_message(COLOR_ERROR, ERROR_INVALID_DATA);
        } else print_system_message(COLOR_ERROR, GetLastError());
        VirtualFree(readBuffer, 0, MEM_RELEASE);
        readBuffer = NULL;
      } else print_system_message(COLOR_ERROR, GetLastError());
    } else print_system_message(COLOR_ERROR, GetLastError());
    CloseHandle(hReadVolume);
    hReadVolume = NULL;
  } else print_system_message(COLOR_ERROR, GetLastError());
  return bResult;
}

/* First run: create the test.
 *
 * File layout:
 *
 *   [ 32 MB random padding ][ data block ][ 32 MB random padding ]
 *
 * The random padding isolates the data block from the file
 * boundaries, so its clusters are less likely to be shared with
 * filesystem metadata or neighboring files. The random data block
 * is written, flushed, located on disk (VCN -> LCN), then the file
 * is deleted so the filesystem can TRIM the freed blocks. The
 * details needed by verify() are saved to a JSON file. */
static VOID create(VOID) {
  WCHAR drive[3];
  WCHAR pathBuf[4096];
  if (GetCurrentDirectory(4096, pathBuf) >= 2 && pathBuf[1] == L':') {
    HANDLE hVolume;
    WCHAR ntDrivePath[MAX_PATH];
    _snwprintf_s(drive, 3, 2, L"%s", pathBuf);
    wprintf(L"USAGE: Place this program file on the same drive you'd like to test TRIM on, and run it.\n\n");
    wprintf(L"Press Enter to test drive %s\n", drive);
    readln();
    _snwprintf_s(ntDrivePath, MAX_PATH, MAX_PATH, L"\\\\.\\%s", drive);
    /* Open volume handle with share mode that allows concurrent reads/writes. */
    hVolume = CreateFile(ntDrivePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    if (hVolume != INVALID_HANDLE_VALUE) {
      wprintf(L"Querying Volume status...\n");
      if (QueryingVolumeStatus(drive)) {
        NTFS_VOLUME_DATA_BUFFER *vdf;
      #ifdef BEHAVIOR_DETECTION
        TRIMREAD behavior;
        /* Optional: query drive TRIM read behavior if compilation flag is set. */
        wprintf(L"Querying TRIM read behavior...\n");
        QueryTrimReadBehavior(hVolume, &behavior);
      #endif
        /* Allocate buffer large enough for both basic and extended NTFS data. */
        vdf = (NTFS_VOLUME_DATA_BUFFER *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(NTFS_VOLUME_DATA_BUFFER) + sizeof(LOCALNEVD));
        if (vdf) {
          HANDLE hFile;
          wprintf(L"Querying NTFS information...\n");
          QueryingVolumeInformation(hVolume, vdf);
          wprintf(L"Creating %s...\n", DATAFILENAME);
          hFile = CreateFile(DATAFILENAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING, NULL);
          if (hFile != INVALID_HANDLE_VALUE) {
            wprintf(L"Querying file attributes...\n");
            if (QueryingFileAttributes(hFile)) {
              wprintf(L"Querying file paths...\n");
              if (QueryingFilePaths(hFile, drive)) {
                if (
                #ifdef BEHAVIOR_DETECTION
                  WritingTestFile(vdf, hFile, drive, ntDrivePath, behavior)
                #else
                  WritingTestFile(vdf, hFile, drive, ntDrivePath)
                #endif
                  ) {
                  wprintf(L"Flushing buffers...\n");
                  FlushFileBuffers(hFile);
                  wprintf(L"Deleting file %s ...\n", DATAFILENAME);
                  CloseHandle(hFile);
                  hFile = NULL;
                  DeleteFile(DATAFILENAME);
                  wprintf(L"\n");
                  print_system_message(COLOR_SUCCESS, ERROR_SUCCESS);
                  wprintf(L"Now run this program again to verify that the data has been TRIMmed.\n");
                  wprintf(L"Test file created and deleted, and continuation data saved.\n");
                  wprintf(L"Do what needs to be done to activate the SSD's TRIM functionality, and run this program again.\n");
                  wprintf(L"Usually, you just need to wait a bit (around 20 seconds).\n");
                  wprintf(L"Sometimes, a reboot is necessary.\n\n");
                }
              }
            }
            if (hFile) {
              CloseHandle(hFile);
              hFile = NULL;
              wprintf(L"Deleting file %s ...\n", DATAFILENAME);
              DeleteFile(DATAFILENAME);
            }
          } else print_system_message(COLOR_ERROR, GetLastError());
          HeapFree(GetProcessHeap(), 0, vdf);
          vdf = NULL;
        } else print_system_message(COLOR_ERROR, GetLastError());
      }
      CloseHandle(hVolume);
      hVolume = NULL;
    } else print_system_message(COLOR_ERROR, GetLastError());
  } else print_system_message(COLOR_ERROR, ERROR_PATH_NOT_FOUND);
}

/* ---------- verify ---------- */

/* Second run: read the data block back from the volume and judge:
 *   - data unchanged (0x00/0xFF mismatch expected but random data
 *     intact) -> TRIM not working, or not kicked in yet (or the
 *     drive is not DZAT); the JSON is kept so the test can re-run;
 *   - data empty (all 0x00 or all 0xFF) -> TRIM works; JSON removed;
 *   - anything else -> indeterminate (the sector was probably
 *     overwritten by another write); JSON removed. */
static VOID verify(VOID) {
  HANDLE hFile;

  /* Load and parse the JSON continuation file written by create(). */
  wprintf(L"Loading continuation data from %s...\n", SAVEFILENAME);
  hFile = CreateFile(SAVEFILENAME, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hFile != INVALID_HANDLE_VALUE) {
    DWORD fsize;
    CHAR *json;

    fsize = GetFileSize(hFile, NULL);
    json = (CHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, fsize + 1);
    if (json) {
      DWORD  dwRet;

      if (ReadFile(hFile, json, fsize, &dwRet, NULL)) {
        if (dwRet == fsize && dwRet != 0) {
          WCHAR *ntDrivePath;
          const CHAR *p;

          json[dwRet] = 0;
          /* "ntDrivePath": quoted string -> newly allocated WCHAR buffer. */
          p = expectKey(json, "ntDrivePath");
          if (*p == '"') p++;
          ntDrivePath = (WCHAR *)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (strlen(p) + 2) * sizeof(WCHAR));
          if (ntDrivePath) {
            DWORD hexLen;
            SIZE_T n;
            CHAR *end;
            LONGLONG offset;
            BYTE *rndBuffer;
            DWORD dwRndSize;
          #ifdef BEHAVIOR_DETECTION
            TRIMREAD behavior;
          #endif

            n = 0;
            while (*p && *p != '"') {
              if (*p == '\\' || (*p & 0x80) == 0) {
                ntDrivePath[n++] = (WCHAR)(BYTE)*p;
                p++;
              }
            }
            if (*p == '"') p++;
            ntDrivePath[n] = 0;

            /* "offset": decimal number. */
            p = expectKey(p, "offset");
            offset = _strtoi64(p, &end, 10);

            /* "rndBuffer": quoted hex string -> byte buffer. */
            p = expectKey(end, "rndBuffer");
            if (*p == '"') p++;
            hexLen = 0;
            while (p[hexLen] && p[hexLen] != '"') hexLen++;
            dwRndSize = hexLen / 2;
            rndBuffer = (BYTE *)VirtualAlloc(NULL, ((dwRndSize)+4095) & ~(DWORD)4095, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            if (rndBuffer) {
              DWORD i;

              for (i = 0; i < dwRndSize; i++) {
                rndBuffer[i] = (BYTE)((((p[2 * i] & 0x0F) + (p[2 * i] >> 6) * 9) << 4) | ((p[2 * i + 1] & 0x0F) + (p[2 * i + 1] >> 6) * 9));
              }
              p += hexLen;
              if (*p == '"') p++;

            #ifdef BEHAVIOR_DETECTION
              p = expectKey(p, "behavior");
              behavior = (TRIMREAD)strtol(p, &end, 10);
            #endif

              wprintColor(COLOR_INFO, L"  Drive path : %s\n", ntDrivePath);
              wprintColor(COLOR_INFO, L"  Offset     : %lld\n", offset);
              wprintColor(COLOR_INFO, L"  Random data: ");
              for (i = 0; i < 16; i++) wprintColor(COLOR_INFO, L"%02X ", rndBuffer[i]);
              wprintf(L"...\n");
            #ifdef BEHAVIOR_DETECTION
              wprintColor(COLOR_INFO, L"  Behavior   : %s\n", behaviorName(behavior));
            #endif

            #ifdef BEHAVIOR_DETECTION
              CheckVolumeData(TRUE, ntDrivePath, offset, dwRndSize, rndBuffer);
            #else
              CheckVolumeData(TRUE, ntDrivePath, offset, dwRndSize, rndBuffer);
            #endif

              VirtualFree(rndBuffer, 0, MEM_RELEASE);
              rndBuffer = NULL;
            } else print_system_message(COLOR_ERROR, GetLastError());
            HeapFree(GetProcessHeap(), 0, ntDrivePath);
            ntDrivePath = NULL;
          } else print_system_message(COLOR_ERROR, GetLastError());
        } else print_system_message(COLOR_ERROR, ERROR_INVALID_DATA);
      } else print_system_message(COLOR_ERROR, GetLastError());
      HeapFree(GetProcessHeap(), 0, json);
      json = NULL;
    } else print_system_message(COLOR_ERROR, GetLastError());
    CloseHandle(hFile);
    hFile = NULL;
  } else print_system_message(COLOR_ERROR, GetLastError());
}

/* Seed the RNG (low-resolution tick count is fine: the values only
 * need to look random, not be unpredictable) and run. */
INT main(INT argc, WCHAR *argv[]) {
  HANDLE hToken = NULL;

  wprintf(L"TRIM check v0.9 - Written by Vladimir Panteleev\n");
  wprintf(L"forked from https://github.com/CyberShadow/trimcheck\n");
  wprintf(L"port to c   https://github.com/Rinat84/trimcheck\n\n");

  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
    TOKEN_ELEVATION elev;
    DWORD cb = sizeof(TOKEN_ELEVATION);

    memset(&elev, 0, sizeof(TOKEN_ELEVATION));
    if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(TOKEN_ELEVATION), &cb)) {
      if (elev.TokenIsElevated == 0) {
        wprintColor(COLOR_ERROR, L"Error: This program must be run as Administrator.\n");
        wprintColor(COLOR_ERROR, L"Right-click the executable and select \"Run as administrator\".\n");
      } else {
        if (GetFileAttributes(SAVEFILENAME) == INVALID_FILE_ATTRIBUTES)
          create();
        else
          verify();
      }
    } else print_system_message(COLOR_ERROR, GetLastError());
    CloseHandle(hToken);
    hToken = NULL;
  } else print_system_message(COLOR_ERROR, GetLastError());

  wprintf(L"\nPress Enter to exit...\n");
  readln();
  return 0;
}
