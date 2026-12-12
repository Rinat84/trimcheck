#ifndef TRIMCHECK
#define TRIMCHECK

#include <windows.h>
#include <winioctl.h>
#include <stdio.h>
#include <stdlib.h>

#define DATAFILENAME   L"trimcheck.bin"
#define SAVEFILENAME   L"trimcheck-cont.json"
#define KB            1024
#define MB            (KB * KB)
#define PADDING       32
#define PADDINGSIZE   (PADDING * MB)

#define COLOR_ERROR    (FOREGROUND_RED   | FOREGROUND_INTENSITY)
#define COLOR_SUCCESS  (FOREGROUND_GREEN | FOREGROUND_INTENSITY)
#define COLOR_INFO     (FOREGROUND_RED|FOREGROUND_GREEN | FOREGROUND_INTENSITY)


/* LOCALNEVD mirrors the full NTFS_EXTENDED_VOLUME_DATA as declared in
 * current SDKs (10 fields, 32 bytes). Older headers declare shorter
 * forms of the same structure; a local name keeps the code independent
 * of which SDK this file is compiled against. */

#ifdef _WIN32_WINNT_WINTHRESHOLD
#define LOCALNEVD NTFS_EXTENDED_VOLUME_DATA
#else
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
} LOCALNEVD, *PLOCALNEVD;
#endif

#ifdef BEHAVIOR_DETECTION
typedef enum {
  TRB_UNKNOWN = 0,  /* could not determine */
  TRB_NONTRIM = 1,  /* non-determinate read after TRIM */
  TRB_DRAT    = 2,  /* deterministic after TRIM, but not zeros */
  TRB_DZAT    = 3,  /* reads after TRIM return zeros */
} TRIMREAD;

#if !NTDDI_WIN10 || (NTDDI_VERSION < NTDDI_WIN10)
#ifndef BusTypeNvme
#define BusTypeNvme 17
#endif
#ifndef StorageAdapterProtocolSpecificProperty
#define StorageAdapterProtocolSpecificProperty 50
#endif
#ifndef ProtocolTypeAta
#define ProtocolTypeAta                        2
#endif
#ifndef ProtocolTypeNvme
#define ProtocolTypeNvme                       3
#endif
#ifndef AtaDataTypeIdentify
#define AtaDataTypeIdentify                    1
#endif
#ifndef NVMeDataTypeIdentify
#define NVMeDataTypeIdentify                   1
#endif
#ifndef NVME_IDENTIFY_CNS_SPECIFIC_NAMESPACE
#define NVME_IDENTIFY_CNS_SPECIFIC_NAMESPACE   0x0
#endif
#ifndef NVME_NAMESPACE_ALL
#define NVME_NAMESPACE_ALL                     0xFFFFFFFF
#endif

/* mirrors STORAGE_PROTOCOL_SPECIFIC_DATA */
typedef struct _STORAGE_PROTOCOL_SPECIFIC_DATA {
  DWORD ProtocolType;
  DWORD DataType;
  DWORD ProtocolDataRequestValue;
  DWORD ProtocolDataRequestSubValue;
  DWORD ProtocolDataOffset;
  DWORD ProtocolDataLength;
  DWORD FixedProtocolReturnData;
  DWORD ProtocolDataRequestSubValue2;
  DWORD ProtocolDataRequestSubValue3;
  DWORD ProtocolDataRequestSubValue4;
} STORAGE_PROTOCOL_SPECIFIC_DATA, *PSTORAGE_PROTOCOL_SPECIFIC_DATA;

/* mirrors STORAGE_PROTOCOL_DATA_DESCRIPTOR */
typedef struct {
  DWORD Version;
  DWORD Size;
  STORAGE_PROTOCOL_SPECIFIC_DATA ProtocolSpecificData;
} TC_PROTO_DESC;
#else
#define TC_PROTO_DESC STORAGE_PROTOCOL_DATA_DESCRIPTOR
#endif

/* mirrors STORAGE_PROPERTY_QUERY */
typedef struct {
  DWORD PropertyId;
  DWORD QueryType;
  STORAGE_PROTOCOL_SPECIFIC_DATA AdditionalParameters;
} TC_QUERY;


#ifdef _NTATA_
#define SIZE_ATA_DATA sizeof(IDENTIFY_DEVICE_DATA)
#else
#define SIZE_ATA_DATA 512
#endif
#ifdef NVME_STREAMS_ID_MAX
#define SIZE_NVME_DATA sizeof(NVME_IDENTIFY_NAMESPACE_DATA)
#else
#define SIZE_NVME_DATA 4096
#endif

#endif
#endif
