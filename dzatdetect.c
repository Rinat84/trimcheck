
/* ---------- DRAT / RZAT / DLFEAT detection ----------
 * Minimal local definitions of the STORAGE_PROTOCOL_QUERY_PROPERTY
 * structures (documented for Windows 8+). Kept independent of the SDK
 * version so this builds with MSVC 2010 / Windows SDK 7.0a. */

#define TC_PROP_PROTOCOL_SPECIFIC  50  /* StorageDeviceProtocolSpecificProperty */
#define TC_PROTO_ATA               2
#define TC_PROTO_NVME              3
#define TC_ATA_DATA_IDENTIFY       1
#define TC_NVME_DATA_IDENTIFY      1

#ifndef BusTypeNvme
#define BusTypeNvme 17
#endif

typedef struct {
  DWORD protocolType;
  DWORD dataType;
  DWORD requestValue;
  DWORD requestSubValue;
  DWORD dataOffset;
  DWORD dataLength;
  DWORD fixedReturn;
  DWORD reserved[3];
} TC_PROTO_DATA;

typedef struct {
  DWORD version;
  DWORD size;
  TC_PROTO_DATA protoData;
} TC_PROTO_DESC;

typedef struct {  /* mirrors STORAGE_PROPERTY_QUERY */
  DWORD propertyId;
  DWORD queryType;
  TC_PROTO_DATA protoData;
} TC_QUERY;

static BOOL queryProtocolData(HANDLE hDevice, const TC_QUERY *query,
  BYTE *outBuf, DWORD outSize, const BYTE **data) {
  TC_PROTO_DESC *desc;
  DWORD bytes = 0;

  *data = NULL;
  if (!DeviceIoControl(hDevice, IOCTL_STORAGE_QUERY_PROPERTY,
    (void *)query, sizeof(*query), outBuf, outSize, &bytes, NULL))
    return FALSE;
  if (bytes < sizeof(TC_PROTO_DESC))
    return FALSE;
  desc = (TC_PROTO_DESC *)outBuf;
  if (desc->version != 1 || bytes < (DWORD)sizeof(TC_PROTO_DESC) + query->protoData.dataOffset + query->protoData.dataLength)
    return FALSE;
  /* dataOffset is relative to the start of TC_PROTO_DATA */
  *data = (const BYTE *)&desc->protoData + desc->protoData.dataOffset;
  return TRUE;
}

static DWORD getBusType(HANDLE hDevice) {
  STORAGE_PROPERTY_QUERY q;
  BYTE out[512];
  STORAGE_DEVICE_DESCRIPTOR *d;
  DWORD bytes = 0;

  q.PropertyId = StorageDeviceProperty;
  q.QueryType = PropertyStandardQuery;
  if (!DeviceIoControl(hDevice, IOCTL_STORAGE_QUERY_PROPERTY, &q, sizeof(q),
    out, sizeof(out), &bytes, NULL))
    return 0;
  if (bytes < sizeof(STORAGE_DEVICE_DESCRIPTOR))
    return 0;
  d = (STORAGE_DEVICE_DESCRIPTOR *)out;
  return d->BusType;
}

static TrimReadBehavior queryAtaBehavior(HANDLE hDevice) {
  BYTE outBuf[1024];
  TC_QUERY query;
  const BYTE *data;
  const WORD *id;

  ZeroMemory(&query, sizeof(query));
  query.propertyId = TC_PROP_PROTOCOL_SPECIFIC;
  query.protoData.protocolType = TC_PROTO_ATA;
  query.protoData.dataType = TC_ATA_DATA_IDENTIFY;
  query.protoData.dataOffset = sizeof(TC_PROTO_DATA);
  query.protoData.dataLength = 512;
  if (!queryProtocolData(hDevice, &query, outBuf, sizeof(outBuf), &data))
    return TRB_UNKNOWN;
  id = (const WORD *)data;
  if (!(id[169] & 0x0001))  /* word 169, bit 0: DATA SET MANAGEMENT (TRIM) */
    return TRB_UNKNOWN;
  if (id[69] & 0x4000)      /* word 69, bit 14: DRAT */
    return (id[69] & 0x0020)?TRB_RZAT:TRB_DRAT;  /* word 69, bit 5: RZAT */
  return TRB_NONDET;
}

static TrimReadBehavior queryNvmeBehavior(HANDLE hDevice) {
  BYTE outBuf[8192];
  TC_QUERY query;
  const BYTE *data;
  DWORD candidates[3];
  int i;

  /* NSID candidates: broadcast, then 0 and 1 - stornvme resolves the
   * namespace of the device handle for these in practice */
  candidates[0] = 0xFFFFFFFF;
  candidates[1] = 0;
  candidates[2] = 1;
  for (i = 0; i < 3; i++) {
    ZeroMemory(&query, sizeof(query));
    query.propertyId = TC_PROP_PROTOCOL_SPECIFIC;
    query.protoData.protocolType = TC_PROTO_NVME;
    query.protoData.dataType = TC_NVME_DATA_IDENTIFY;
    query.protoData.requestValue = 1;              /* CNS = 1: Identify Namespace */
    query.protoData.requestSubValue = candidates[i];
    query.protoData.dataOffset = sizeof(TC_PROTO_DATA);
    query.protoData.dataLength = 4096;
    if (!queryProtocolData(hDevice, &query, outBuf, sizeof(outBuf), &data))
      continue;
    switch (data[33] & 0x07) {  /* DLFEAT (byte 33), bits 2:0 */
      case 0x01: return TRB_RZAT;
      case 0x02: return TRB_FFAT;
      case 0x00: return TRB_NONDET;
      default:   return TRB_DRAT;
    }
  }
  return TRB_UNKNOWN;
}

static TrimReadBehavior queryTrimReadBehavior(HANDLE hDevice) {
  DWORD bus;
  TrimReadBehavior b;

  bus = getBusType(hDevice);
  if (bus == BusTypeNvme)
    return queryNvmeBehavior(hDevice);
  if (bus == BusTypeAta || bus == BusTypeSata)
    return queryAtaBehavior(hDevice);
  /* Unknown bus (USB bridge etc.) - try both protocols */
  b = queryAtaBehavior(hDevice);
  if (b == TRB_UNKNOWN)
    b = queryNvmeBehavior(hDevice);
  return b;
}

static const wchar_t *behaviorName(TrimReadBehavior b) {
  switch (b) {
    case TRB_NONDET: return L"non-determinate read after TRIM";
    case TRB_DRAT:   return L"DRAT (deterministic, not zeroed)";
    case TRB_RZAT:   return L"RZAT (zeros after TRIM)";
    case TRB_FFAT:   return L"0xFF after TRIM (NVMe)";
    default:         return L"unknown";
  }
}
