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

#define BITLOCKER_DETECTION
#define DZAT_DETECTION

#ifndef UNICODE
#define UNICODE
#endif
#ifdef UNICODE
#define _UNICODE
#endif

#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <setjmp.h>
#include <stdlib.h>

#define DATAFILENAME   L"trimcheck.bin"
#define SAVEFILENAME   L"trimcheck-cont.json"
#define MB            (1024 * 1024)
#define PADDINGSIZE_MB 32

#define COLOR_RED    (FOREGROUND_RED   | FOREGROUND_INTENSITY)
#define COLOR_GREEN  (FOREGROUND_GREEN | FOREGROUND_INTENSITY)

#ifdef DZAT_DETECTION
typedef enum {
  TRB_UNKNOWN = 0,  /* could not determine */
  TRB_NONDET = 1,  /* non-determinate read after TRIM */
  TRB_DRAT = 2,  /* deterministic after TRIM, but not zeros */
  TRB_RZAT = 3,  /* reads after TRIM return zeros */
  TRB_FFAT = 4   /* reads after TRIM return 0xFF (NVMe) */
} TrimReadBehavior;
#endif

/* Continuation data persisted between the two runs of the test;
 * serialized to SAVEFILENAME (trimcheck-cont.json). */
typedef struct SaveData {
  WCHAR *ntDrivePath;
  ULONGLONG offset;
  BYTE *rndBuffer;
  SIZE_T rndSize;
#ifdef DZAT_DETECTION
  TrimReadBehavior behavior;
#endif
} SaveData;

/* Extended version of NTFS_EXTENDED_VOLUME_DATA: older SDKs (7.0a)
 * declare a truncated form of the structure (only ByteCount and the
 * version fields); the full one appeared in the Windows 8 SDK. The
 * field layout is identical to the full structure - the first 12
 * bytes match the truncated SDK version, so the pointer cast is
 * legal. Actual presence of the fields is checked via ByteCount. */
typedef struct {
  DWORD ByteCount;
  WORD  MajorVersion;
  WORD  MinorVersion;
  DWORD BytesPerPhysicalSector;
  WORD  LfsMajorVersion;
  WORD  LfsMinorVersion;
  DWORD MaxDeviceTrimExtentCount;
  DWORD MaxDeviceTrimByteCount;
  DWORD MaxVolumeTrimExtentCount;
  DWORD MaxVolumeTrimByteCount;
} NTFS_EXTENDED_VOLUME_DATA_EX, *PNTFS_EXTENDED_VOLUME_DATA_EX;

static jmp_buf g_exitJmp;
static HANDLE  g_hTestFile = NULL;

/* Print a string in the given console color, then restore the old one. */
static VOID wprintColor(WORD attr, const WCHAR *s) {
  HANDLE h = GetStdHandle(STD_OUTPUT_HANDLE);
  CONSOLE_SCREEN_BUFFER_INFO info;
  WORD old = FOREGROUND_RED | FOREGROUND_GREEN | FOREGROUND_BLUE;

  if (GetConsoleScreenBufferInfo(h, &info))
    old = info.wAttributes;
  SetConsoleTextAttribute(h, attr);
  wprintf(L"%s", s);
  SetConsoleTextAttribute(h, old);
}

/* Print the error message (with hint, if any), clean up the test
 * file if one is still open, and exit via longjmp. */
static VOID die(const WCHAR *fmt, ...) {
  va_list args;
  if (g_hTestFile) {
    CloseHandle(g_hTestFile);
    DeleteFile(DATAFILENAME);
  }
  wprintColor(COLOR_RED, L"Error: ");
  va_start(args, fmt);
  vwprintf(fmt, args);
  va_end(args);
  wprintf(L"\n");
  longjmp(g_exitJmp, 1);
}

/* Build an absolute path: current directory + relative name. */
static VOID absolutePath(const WCHAR *rel, WCHAR *buf, DWORD cch) {
  DWORD n = GetCurrentDirectory(cch, buf);

  if (n == 0 || n >= cch)die(L"Get current directory failed");
  if (buf[wcslen(buf) - 1] != L'\\') wcscat(buf, L"\\");
  wcscat(buf, rel);
}

/* Extract the drive name (e.g. "C:") from a path. */
static VOID driveName(const WCHAR *path, WCHAR *buf, DWORD cch) {
  const WCHAR *colon = wcschr(path, L':');
  DWORD len;

  if (colon == NULL || colon == path)die(L"Path has no drive name");
  len = (DWORD)((colon - path) + 1);
  if (len > cch)die(L"Buffer too small");
  wcsncpy(buf, path, len);
  buf[len] = 0;
}

/* Print 16 bytes as hex. */
static VOID printHex16(const BYTE *p) {
  INT i;

  for (i = 0; i < 16; i++)
    wprintf(L"%02X ", p[i]);
}

/* Fill a buffer with pseudo-random bytes (rand() is seeded in main). */
static VOID fillRandom(BYTE *buf, SIZE_T len) {
  SIZE_T i;

  for (i = 0; i < len; i++)
    buf[i] = (BYTE)(rand() & 0xFF);
}

/* Return 1 if s ends with the given suffix. */
static INT endsWith(const WCHAR *s, const WCHAR *suffix) {
  SIZE_T ls = wcslen(s), lf = wcslen(suffix);

  if (lf > ls) return 0;
  return wcscmp(s + ls - lf, suffix) == 0;
}

/* Return 1 if all bytes in the buffer equal v. */
static INT allBytesEq(const BYTE *p, SIZE_T len, BYTE v) {
  SIZE_T i;

  for (i = 0; i < len; i++)
    if (p[i] != v) return 0;
  return 1;
}

/* Read and discard one line from stdin (pause before exit). */
static VOID readln(VOID) {
  WCHAR line[256];

  fgetws(line, 256, stdin);
}

#ifdef BITLOCKER_DETECTION
#include "bitlocker.c"
#endif
#ifdef DZAT_DETECTION
#include "dzatdetect.c"
#endif

/* Write the whole buffer or die. */
static VOID writeBuf(HANDLE hFile, const BYTE *data, SIZE_T len) {
  DWORD dwNumberOfBytesWritten;

  WriteFile(hFile, data, (DWORD)len, &dwNumberOfBytesWritten, NULL);
  if (len != dwNumberOfBytesWritten)die(L"Wrote only %lu out of %u bytes", dwNumberOfBytesWritten, (UINT)len);
}

/* ---------- JSON parser (UTF-8/ASCII) ---------- */
#include "parsejson.c"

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
  WCHAR pathBuf[4096];
  WCHAR fsName[16], drive[16], drivePathBS[20], ntDrivePath[20];
  WCHAR *paths[4];
  DWORD dwRet, dwFileSize;
  DWORD kinds[4];
  SIZE_T dataSize;
  BYTE *rndBuffer, *garbageData;
  HANDLE hFile, hVolume;
  PNTFS_VOLUME_DATA_BUFFER vd;
  PNTFS_EXTENDED_VOLUME_DATA_EX ext;
  BY_HANDLE_FILE_INFORMATION fileInformation;
  STARTING_VCN_INPUT_BUFFER startingVCN;
  PRETRIEVAL_POINTERS_BUFFER rpb;
  LONGLONG dataStartVCN, dataEndVCN, currentVCN, dataLCN;
  ULONGLONG offset;
  INT i;
#ifdef DZAT_DETECTION
  TrimReadBehavior behavior;
#endif

  wprintf(L"USAGE: Place this program file on the same drive you'd like to test TRIM on, and run it.\n\n");
  absolutePath(DATAFILENAME, pathBuf, 4096);
  driveName(pathBuf, drive, 16);
  wprintf(L"Press Enter to test drive %s...\n", drive);
  readln();
#ifdef BITLOCKER_DETECTION
  wprintf(L"Querying BitLocker status...\n");
  bitLockerGate();
#endif
  wcscpy(drivePathBS, drive);
  wcscat(drivePathBS, L"\\");
  wcscpy(ntDrivePath, L"\\\\.\\");
  wcscat(ntDrivePath, drive);

  /* Refuse to run on non-NTFS volumes: FSCTL_GET_NTFS_VOLUME_DATA
     returns ERROR_INVALID_FUNCTION on FAT/exFAT and the rest of the
     test (extents, volume data) is NTFS-specific anyway. */
  GetVolumeInformation(drivePathBS, NULL, 0, NULL, NULL, NULL, fsName, 16);
  if (wcscmp(fsName, L"NTFS") != 0)die(L"Drive %s is not formatted as NTFS (found: %s). This test requires an NTFS volume.", drive, fsName);

  hVolume = CreateFile(ntDrivePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  if (hVolume == INVALID_HANDLE_VALUE) die(L"Cannot open %s", drivePathBS);

#ifdef DZAT_DETECTION
  wprintf(L"Querying drive TRIM read behavior (DRAT/RZAT/DLFEAT)...\n");
  behavior = TRB_UNKNOWN;
  behavior = queryTrimReadBehavior(hVolume);
  wprintf(L"  Drive reports: %s\n", behaviorName(behavior));
#endif

  /* FSCTL_GET_NTFS_VOLUME_DATA returns NTFS_VOLUME_DATA_BUFFER,
  * optionally followed by NTFS_EXTENDED_VOLUME_DATA_EX. Print the
  * extended fields only if the driver actually returned them
  * (checked by dwRet). BytesPerPhysicalSector and the TRIM limits
  * are informational: they show what the drive reports. */
  wprintf(L"Querying %s NTFS volume information...\n", drivePathBS);
  vd = (PNTFS_VOLUME_DATA_BUFFER)HeapAlloc(GetProcessHeap(), 0, sizeof(NTFS_VOLUME_DATA_BUFFER) + sizeof(NTFS_EXTENDED_VOLUME_DATA_EX));
  if (!DeviceIoControl(hVolume, FSCTL_GET_NTFS_VOLUME_DATA, NULL, 0, vd, sizeof(NTFS_VOLUME_DATA_BUFFER) + sizeof(NTFS_EXTENDED_VOLUME_DATA_EX), &dwRet, NULL)) {
    CloseHandle(hVolume);
    die(L"Querying %s NTFS volume information failed...", drivePathBS);
  }

  CloseHandle(hVolume);
  hVolume = NULL;

  wprintf(L"  %s has %lu bytes per sector, and %lu bytes per cluster.\n", drivePathBS, vd->BytesPerSector, vd->BytesPerCluster);
  wprintf(L"  %I64u out of %I64u clusters are free.\n", vd->FreeClusters.QuadPart, vd->TotalClusters.QuadPart);
  if (dwRet >= sizeof(NTFS_VOLUME_DATA_BUFFER) + sizeof(NTFS_EXTENDED_VOLUME_DATA_EX)) {
    ext = (PNTFS_EXTENDED_VOLUME_DATA_EX)((BYTE *)vd + sizeof(NTFS_VOLUME_DATA_BUFFER));
    wprintf(L"  NTFS version %hu.%hu, LFS %hu.%hu\n", ext->MajorVersion, ext->MinorVersion, ext->LfsMajorVersion, ext->LfsMinorVersion);
    wprintf(L"  NTFS-reported physical sector size: %lu bytes\n", ext->BytesPerPhysicalSector);
    wprintf(L"  TRIM limits: device %lu extents %lu bytes, volume %lu extents %lu bytes\n", ext->MaxDeviceTrimExtentCount, ext->MaxDeviceTrimByteCount, ext->MaxVolumeTrimExtentCount, ext->MaxVolumeTrimByteCount);
  } else {
    wprintf(L"  Extended volume information not available\n");
  }

  /* Data block size: 16 KB, raised to the cluster size if needed.
   * It must be cluster-aligned and never smaller than the NTFS
   * record size, so the data always lands in real clusters and
   * never in an MFT entry. Also check that the volume has room
   * for the data block plus both paddings. */
  dataSize = 16 * 1024;
  if (vd->BytesPerCluster > dataSize) dataSize = (SIZE_T)vd->BytesPerCluster;
  if (dataSize % (SIZE_T)vd->BytesPerCluster != 0) die(L"Unsupported cluster size %lu.", vd->BytesPerCluster);
  if ((ULONGLONG)vd->FreeClusters.QuadPart * vd->BytesPerCluster < (ULONGLONG)PADDINGSIZE_MB * MB * 2 + dataSize)die(L"Disk space is too low!");

  /* Get the test file path in four forms (DOS, GUID, NT device,
   * drive-relative). All must describe the same underlying file;
   * consistency is checked below (including the reparse-point
   * guard). */
  wprintf(L"Creating %s...\n", DATAFILENAME);
  hFile = CreateFile(DATAFILENAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_WRITE_THROUGH | FILE_FLAG_NO_BUFFERING, NULL);
  if (hFile == INVALID_HANDLE_VALUE) die(L"Cannot open file %s for writing", DATAFILENAME);
  g_hTestFile = hFile;

  GetFileInformationByHandle(hFile, &fileInformation);
  if (fileInformation.dwFileAttributes & FILE_ATTRIBUTE_COMPRESSED)die(L"TrimCheck cannot reliably work on a compressed filesystem. Please rerun from an uncompressed directory.");

  wprintf(L"Querying file final paths...\n");
  kinds[0] = VOLUME_NAME_DOS;
  kinds[1] = VOLUME_NAME_GUID;
  kinds[2] = VOLUME_NAME_NT;
  kinds[3] = VOLUME_NAME_NONE;

  for (i = 0; i < 4; i++) {
    DWORD len = GetFinalPathNameByHandle(hFile, pathBuf, 4096, kinds[i] | FILE_NAME_NORMALIZED);
    if (len == 0 || len >= 4096) die(L"Protocol does not support queries for normalized paths");
    paths[i] = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (len + 1) * sizeof(WCHAR));
    wcscpy(paths[i], pathBuf);
  }
  wprintf(L"  DOS  : %s\n", paths[0]);
  wprintf(L"  GUID : %s\n", paths[1]);
  wprintf(L"  NT   : %s\n", paths[2]);
  wprintf(L"  NONE : %s\n", paths[3]);
  if (!endsWith(paths[0], paths[3]))die(L"DOS  path does not end with NONE path");
  if (!endsWith(paths[1], paths[3]))die(L"GUID path does not end with NONE path");
  if (!endsWith(paths[2], paths[3]))die(L"NT   path does not end with NONE path");

  {
    SIZE_T dosLen = wcslen(paths[0]);
    SIZE_T noneLen = wcslen(paths[3]);
    static WCHAR tmp[4096];
    if (!(dosLen - 4 > noneLen))die(L"Unexpected DOS path format");
    wcsncpy(tmp, paths[0] + 4, dosLen - 4 - noneLen);
    tmp[dosLen - 4 - noneLen] = 0;
    if (wcscmp(ntDrivePath + 4, tmp))die(L"Current directory seems to be located under a reparse point which points to another drive. Try placing the program file in theroot directory of the drive you wish to test.");
  }

  for (i = 0; i < 4; i++)HeapFree(GetProcessHeap(), 0, paths[i]);

  garbageData = (BYTE *)HeapAlloc(GetProcessHeap(), 0, MB);

  wprintf(L"Writing padding (%d bytes)...\n", PADDINGSIZE_MB * MB);
  for (i = 0; i < PADDINGSIZE_MB; i++) {
    fillRandom(garbageData, MB);
    writeBuf(hFile, garbageData, MB);
  }

  wprintf(L"Generating random target data block (%u bytes)...\n", (UINT)dataSize);
  rndBuffer = (BYTE *)HeapAlloc(GetProcessHeap(), 0, ((dataSize)+4095) & ~(UINT_PTR)4095);
  fillRandom(rndBuffer, dataSize);
  wprintf(L"  First 16 bytes: ");
  printHex16(rndBuffer);
  wprintf(L"...\n");
  wprintf(L"Writing random data block (%u bytes)...\n", (UINT)dataSize);
  writeBuf(hFile, rndBuffer, dataSize);

  wprintf(L"Writing padding (%d bytes)...\n", PADDINGSIZE_MB * MB);
  for (i = 0; i < PADDINGSIZE_MB; i++) {
    fillRandom(garbageData, MB);
    writeBuf(hFile, garbageData, MB);
  }

  HeapFree(GetProcessHeap(), 0, garbageData);

  wprintf(L"Flushing buffers...\n");
  FlushFileBuffers(hFile);

  wprintf(L"Checking file size...\n");
  dwFileSize = GetFileSize(hFile, NULL);
  if (dwFileSize != (DWORD)PADDINGSIZE_MB * MB * 2 + dataSize)die(L"Unexpected file size");
  wprintf(L"  File size: %lu\n", dwFileSize);

  wprintf(L"Querying file extent information...\n");
  rpb = (PRETRIEVAL_POINTERS_BUFFER)HeapAlloc(GetProcessHeap(), 0, sizeof(RETRIEVAL_POINTERS_BUFFER) + (dwFileSize / vd->BytesPerCluster) * sizeof(rpb->Extents));
  startingVCN.StartingVcn.QuadPart = 0;
  if (!DeviceIoControl(hFile, FSCTL_GET_RETRIEVAL_POINTERS, &startingVCN, sizeof(STARTING_VCN_INPUT_BUFFER),
    rpb, sizeof(RETRIEVAL_POINTERS_BUFFER) + (dwFileSize / vd->BytesPerCluster) * sizeof(rpb->Extents),
    &dwRet, NULL))die(L"file extent information.");

  CloseHandle(hFile);

  dataStartVCN = (ULONGLONG)PADDINGSIZE_MB * MB / vd->BytesPerCluster;
  dataEndVCN = dataStartVCN + dataSize / vd->BytesPerCluster;
  wprintf(L"  Data is located at Virtual Cluster Numbers %I64d-%I64d within file.\n", dataStartVCN, dataEndVCN - 1);
  /* Walk the extents: translate file VCNs (virtual cluster numbers,
   * positions inside the file) to LCNs (logical cluster numbers,
   * positions on the volume). The extent covering the data block
   * yields its LCN; the physical byte offset of the data is
   * dataLCN * BytesPerCluster. */
  wprintf(L"Querying file physical location...\n");
  dataLCN = -1;
  currentVCN = rpb->StartingVcn.QuadPart;
  wprintf(L"  %s has %d extent(s):\n", DATAFILENAME, (INT)rpb->ExtentCount);
  for (i = 0; i < (INT)rpb->ExtentCount; i++) {
    LONGLONG startVCN = currentVCN;
    LONGLONG endVCN = rpb->Extents[i].NextVcn.QuadPart;

    if (startVCN == endVCN - 1)
      wprintf(L"    Extent %lu: Virtual cluster %I64d is located at LCN %I64d\n", i, startVCN, rpb->Extents[i].Lcn.QuadPart);
    else
      wprintf(L"    Extent %lu: Virtual clusters %I64d-%I64d are located at LCN %I64d\n", i, startVCN, endVCN - 1, rpb->Extents[i].Lcn.QuadPart);
    if (rpb->Extents[i].Lcn.QuadPart < 0)die(L"Data extent is sparse");
    if (startVCN <= dataStartVCN && endVCN >= dataEndVCN) {
      wprintf(L"       >>this is the extent containing our data<<\n");
      dataLCN = rpb->Extents[i].Lcn.QuadPart + (dataStartVCN - startVCN);
    }
    currentVCN = endVCN;
  }
  for (i = 0; i < (INT)rpb->ExtentCount; i++)
    if (rpb->Extents[i].Lcn.QuadPart <= 0)die(L"The Logical Cluster Number of extent is not set. Perhaps the file is compressed?");
  if (dataLCN < 0)die(L"Could not find the extent of the data part of file.");
  /* Physical byte offset of the data block on the volume. */
  offset = (ULONGLONG)dataLCN * vd->BytesPerCluster;

  HeapFree(GetProcessHeap(), 0, rpb);
  HeapFree(GetProcessHeap(), 0, vd);

  wprintf(L"Data starts at offset %I64u on %s\n", offset, ntDrivePath);

#ifdef DZAT_DETECTION
  wprintf(L"Saving continuation data to %s...\n", SAVEFILENAME);
  saveJson(SAVEFILENAME, ntDrivePath, offset, rndBuffer, dataSize, behavior);
#else
  wprintf(L"Saving continuation data to %s...\n", SAVEFILENAME);
  saveJson(SAVEFILENAME, ntDrivePath, offset, rndBuffer, dataSize);
#endif
  HeapFree(GetProcessHeap(), 0, rndBuffer);

  /* Flush OS write caches for the volume (FlushFileBuffers on the
   * volume handle), so the deletion reaches the drive before TRIM. */
  wprintf(L"Flushing buffers on %s...\n", drivePathBS);
  if (!hVolume) hVolume = CreateFile(ntDrivePath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
  if (hVolume == INVALID_HANDLE_VALUE) die(L"Cannot open %s", drivePathBS);

  wprintf(L"  Flushing buffers...\n");
  FlushFileBuffers(hVolume);
  wprintf(L"Deleting file...\n");
  DeleteFile(DATAFILENAME);
  wprintf(L"  Flushing buffers...\n");
  FlushFileBuffers(hVolume);
  CloseHandle(hVolume);


  wprintf(L"\n");
  wprintColor(COLOR_GREEN, L"Success!\n");
  wprintf(L"Now run this program again to verify that the data has been TRIMmed.\n");
  wprintf(L"Test file created and deleted, and continuation data saved.\n");
  wprintf(L"Do what needs to be done to activate the SSD's TRIM functionality, and run this program again.\n");
  wprintf(L"Usually, you just need to wait a bit (around 20 seconds).\n");
  wprintf(L"Sometimes, a reboot is necessary.\n\n");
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
  SaveData sd;
  BYTE *readBuffer;
  DWORD fsize, nread;
  DWORD dwNumberOfBytesRead;
  CHAR *text, *end;
  const CHAR *p;
  HANDLE hFile;
  HANDLE hDriveRead;
  LARGE_INTEGER liOffset;


  /* Load and parse the JSON continuation file written by create(). */
  wprintf(L"Loading continuation data from %s...\n", SAVEFILENAME);
  hFile = CreateFile(SAVEFILENAME, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
  if (hFile == INVALID_HANDLE_VALUE)die(L"Cannot open save file %s", SAVEFILENAME);
  fsize = GetFileSize(hFile, NULL);
  if (fsize == INVALID_FILE_SIZE)die(L"Corrupt continuation data file");

  text = (CHAR *)HeapAlloc(GetProcessHeap(), 0, fsize + 1);
  ReadFile(hFile, text, fsize, &nread, NULL);
  if (nread != fsize) die(L"Read only %lu out of %u bytes", nread, fsize);
  text[nread] = 0;
  CloseHandle(hFile);

  p = expectKey(text, "ntDrivePath");
  p = parseStringValue(p, &sd.ntDrivePath);
  p = expectKey(p, "offset");
  sd.offset = _strtoui64(p, &end, 10);
  if (end == p) die(L"Corrupt continuation data file");
  p = expectKey(end, "rndBuffer");
  p = parseHexValue(p, &sd.rndBuffer, &sd.rndSize);

#ifdef DZAT_DETECTION
  sd.behavior = TRB_UNKNOWN;
  p = skipWs(p);
  if (*p == ',') {
    p = expectKey(p + 1, "behavior");
    sd.behavior = (TrimReadBehavior)strtol(p, &end, 10);
    if (end == p)die(L"Corrupt continuation data file");
  }
#endif
  HeapFree(GetProcessHeap(), 0, text);

  wprintf(L"  Drive path   :  %s\n", sd.ntDrivePath);
  wprintf(L"  Offset       :  %I64u\n", sd.offset);
  wprintf(L"  Random data  : ");
  printHex16(sd.rndBuffer);
  wprintf(L"...\n\n");

  /* Read dataSize bytes directly from the volume at the given offset.
   * FILE_FLAG_NO_BUFFERING bypasses the OS cache, so we read what the
   * drive actually returns, not cached data. */
  wprintf(L"Reading raw volume data...\n");
  wprintf(L"  Opening %s...\n", sd.ntDrivePath);
  hDriveRead = CreateFile(sd.ntDrivePath, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_NO_BUFFERING, NULL);
  if (hDriveRead == INVALID_HANDLE_VALUE) die(L"Cannot open %s", sd.ntDrivePath);

  wprintf(L"  Seeking to position %I64u...\n", sd.offset);
  liOffset.QuadPart = (LONGLONG)sd.offset;
  SetFilePointerEx(hDriveRead, liOffset, NULL, FILE_BEGIN);

  wprintf(L"  Reading %u bytes...\n", (UINT)sd.rndSize);
  readBuffer = (BYTE *)HeapAlloc(GetProcessHeap(), 0, sd.rndSize);
  dwNumberOfBytesRead = 0;
  if (!ReadFile(hDriveRead, readBuffer, (DWORD)sd.rndSize, &dwNumberOfBytesRead, NULL))die(L"reading %u bytes", (UINT)sd.rndSize);
  if (dwNumberOfBytesRead != sd.rndSize) die(L"Read only %lu out of %u bytes", dwNumberOfBytesRead, (UINT)sd.rndSize);

  wprintf(L"  First 16 bytes: ");
  printHex16(readBuffer);
  wprintf(L"...\n");

  CloseHandle(hDriveRead);

  if (allBytesEq(readBuffer, sd.rndSize, 0x00) || allBytesEq(readBuffer, sd.rndSize, 0xFF)) {
    wprintf(L"\n");
    wprintColor(COLOR_GREEN, L"CONCLUSION: TRIM appears to be WORKING!\n\n");
    wprintf(L"Data is empty (filled with 0x%02X bytes).\n", readBuffer[0]);
  #ifdef DZAT_DETECTION
    if (sd.behavior == TRB_RZAT && allBytesEq(readBuffer, sd.rndSize, 0xFF))
      wprintf(L"Note: drive reports RZAT but returned 0xFF after TRIM.\n\n");
    else if (sd.behavior == TRB_FFAT && allBytesEq(readBuffer, sd.rndSize, 0))
      wprintf(L"Note: drive reports FFAT but returned zeros after TRIM.\n\n");
    else wprintf(L"\n");
  #else
    wprintf(L"\n");
  #endif
    DeleteFile(SAVEFILENAME);

  } else if (memcmp(readBuffer, sd.rndBuffer, sd.rndSize) == 0) {
    wprintf(L"\n");
    wprintColor(COLOR_RED, L"CONCLUSION: TRIM appears to be NOT WORKING ");
  #ifdef DZAT_DETECTION
    if (sd.behavior == TRB_RZAT || sd.behavior == TRB_FFAT) {
      wprintColor(COLOR_RED, L"yet our data came back intact.\n\n");
      wprintf(L"This drive reports that reads after TRIM return zeros/0xFF.\n");
      wprintf(L"If you have just run the test, wait about 20 seconds and run it again. Also make sure that the TRIM function is enabled (using the fsutil behavior query DisableDeleteNotify command) and that the disk connected via USB supports UASP.\n");
    } else if (sd.behavior == TRB_DRAT || sd.behavior == TRB_NONDET) {
      wprintColor(COLOR_RED, L"not defined for this drive model.\n\n");
      if (sd.behavior == TRB_NONDET) {
        wprintf(L"This drive reports NONDET (non-determinate read after TRIM).\n");
      } else {
        wprintf(L"This drive reports DRAT (deterministic read after TRIM) but NOT RZAT (zeros after TRIM).\n");
      }
      wprintf(L"Such drives may legitimately return the old data after TRIM so trimcheck cannot distinguish this case from \"TRIM not working\".\n");
      wprintf(L"For a definitive answer, test this drive from Linux (blkdiscard on a temporary file, then read it back), or use a kernel-level TRIM monitor.\n");
    } else {
      if (sd.behavior == TRB_UNKNOWN)
        wprintColor(COLOR_RED, L"data unchanged.\n\n");
      wprintf(L"Note: the drive's read-after-TRIM behavior could not bequeried (common behind USB bridges, or on Windows older than Windows 8), so the classic caveat applies: a drive without RZAT support may return the old data even when TRIM works.\n");
    }
  #else
    wprintColor(COLOR_RED, L"data unchanged.\n\n");
    wprintf(L"Note: the drive's read-after-TRIM behavior could not bequeried (common behind USB bridges, or on Windows older than Windows 8), so the classic caveat applies: a drive without RZAT support may return the old data even when TRIM works.\n");
  #endif
    wprintf(L"You can re-run this program to test again with the same data block, or delete %s to create a new test file.\n\n", SAVEFILENAME);

  } else {
    wprintf(L"\n");
    wprintColor(COLOR_RED, L"CONCLUSION: INDETERMINATE data has been changed..\n\n");
    wprintf(L"Possible cause: another program saved data to disk, overwriting the sector containing our test data.\n");
    wprintf(L"Re-run this program and wait less before verifying and try to minimize writes to drive %s.\n\n", sd.ntDrivePath + wcslen(sd.ntDrivePath) - 2);
    DeleteFile(SAVEFILENAME);
  }

  HeapFree(GetProcessHeap(), 0, readBuffer);
  HeapFree(GetProcessHeap(), 0, sd.rndBuffer);
  HeapFree(GetProcessHeap(), 0, sd.ntDrivePath);
}


/* Seed the RNG (low-resolution tick count is fine: the values only
 * need to look random, not be unpredictable) and run. */
INT main(INT argc, CHAR *argv[]) {
  HANDLE hToken = NULL;

  wprintf(L"TRIM check v0.8 - Written by Vladimir Panteleev\n");
  wprintf(L"forked from https://github.com/CyberShadow/trimcheck\n");
  wprintf(L"port to c   https://github.com/Rinat84/trimcheck\n\n");

  if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hToken)) {
    TOKEN_ELEVATION elev;
    DWORD cb = sizeof(elev);

    memset(&elev, 0, sizeof(TOKEN_ELEVATION));
    if (GetTokenInformation(hToken, TokenElevation, &elev, sizeof(elev), &cb)) {
      CloseHandle(hToken);
      if (elev.TokenIsElevated == 0) {
        wprintColor(COLOR_RED, L"Error: This program must be run as Administrator.\n");
        wprintColor(COLOR_RED, L"Right-click the executable and select \"Run as administrator\".\n");
        goto end;
      }
    } else {
      CloseHandle(hToken);
      wprintColor(COLOR_RED, L"Error getting token information.\n");
      goto end;
    }
  } else {
    wprintColor(COLOR_RED, L"Error opening process token.\n");
    goto end;
  }

  srand((UINT)GetTickCount());

  if (setjmp(g_exitJmp) == 0) {
    if (GetFileAttributes(SAVEFILENAME) == INVALID_FILE_ATTRIBUTES)
      create();
    else
      verify();
  }

end:
  wprintf(L"\nPress Enter to exit...\n");
  readln();
  return 0;
}
