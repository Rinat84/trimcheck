/*
 * parsejson.c
 *
 * Minimal JSON writer/parser for the continuation file
 * (trimcheck-cont.json): one flat object with string, integer and
 * hex string fields. Included from trimcheck.c; relies on its
 * helpers (die, wnew, writeBuf).
 */

 /* Serialize the continuation data to a single-line JSON object. */
#ifdef DZAT_DETECT
static VOID saveJson(const WCHAR *path, const WCHAR *ntDrivePath, ULONGLONG offset, const BYTE *rnd, SIZE_T rndSize, TrimReadBehavior behavior) {
#else
static VOID saveJson(const WCHAR * path, const WCHAR * ntDrivePath, ULONGLONG offset, const BYTE * rnd, SIZE_T rndSize) {
#endif
  const WCHAR *p;
  HANDLE hFile;
  SIZE_T i;
  CHAR buf[32];

  hFile = CreateFile(path, GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_DELETE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if ((hFile == INVALID_HANDLE_VALUE)) diefmt(L"Cannot open file %s for writing", SAVEFILENAME);

  writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "{\"ntDrivePath\":\""));
  for (p = ntDrivePath; *p; p++) {
    switch (*p) {
      case L'"':  writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\\\"")); break;
      case L'\\': writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\\\\")); break;
      case L'\n': writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\\n"));  break;
      case L'\r': writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\\r"));  break;
      case L'\t': writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\\t"));  break;
      default:
        /* Note: no surrogate pair encoding here - WCHAR is 16-bit, so
         * *p can never exceed 0xFFFF. Surrogate halves are written
         * one \uXXXX each; parseStringValue reassembles pairs on load.
        if (*p >= 0x10000) {
          ULONG u = (ULONG)*p - 0x10000;
          writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\\u%04X\\u%04X", (UINT)(0xD800 + (u >> 10)), (UINT)(0xDC00 + (u & 0x3FF))));
        } else */
        if (*p < 0x20 || *p > 0x7E) {
          writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\\u%04X", (UINT)*p));
        } else {
          CHAR ch = (CHAR)*p;
          writeBuf(hFile, (const BYTE *)&ch, sizeof(CHAR));
        }
    }
  }
  writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\",\"offset\":%I64u,\"rndBuffer\":\"", offset));
  for (i = 0; i < rndSize; i++) {
    writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "%02X", rnd[i]));
  }
#ifdef DZAT_DETECT
  writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\",\"behavior\":%d}\n", (int)behavior));
#else
  writeBuf(hFile, (const BYTE *)buf, sprintf(buf, "\"}\n"));
#endif
  CloseHandle(hFile);
}


/* Hex digit value, or 0xFFFF if the character is not a hex digit. */
static UINT hexDigit(CHAR c) {
  if (c >= '0' && c <= '9') return (UINT)(c - '0');
  if (c >= 'a' && c <= 'f') return (UINT)(c - 'a' + 10);
  if (c >= 'A' && c <= 'F') return (UINT)(c - 'A' + 10);
  return 0xFFFFu;
}

/* Skip whitespace, opening braces and commas. */
static const CHAR *skipWs(const CHAR * p) {
  while (*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == '{' || *p == ',')
    p++;
  return p;
}

/* Parse "key": and return the position of the value. */
static const CHAR *expectKey(const CHAR * p, const CHAR * key) {
  SIZE_T klen = strlen(key);

  p = skipWs(p);
  if (*p != '"')  die(L"Corrupt continuation data file");
  p++;
  if (strncmp(p, key, klen) != 0)  die(L"Corrupt continuation data file");
  p += klen;
  if (*p != '"')  die(L"Corrupt continuation data file");
  p++;
  p = skipWs(p);
  if (*p != ':')  die(L"Corrupt continuation data file");
  return skipWs(p + 1);
}

/* Parse a JSON string into a newly allocated WCHAR buffer.
 * Handles \u escapes (including surrogate pairs) and raw UTF-8. */
static const CHAR *parseStringValue(const CHAR * p, WCHAR * *out) {
  WCHAR *w;
  SIZE_T n;

  p = skipWs(p);
  if (*p != '"')  die(L"Corrupt continuation data file");
  p++;
  w = (WCHAR *)HeapAlloc(GetProcessHeap(), 0, (strlen(p) + 2) * sizeof(WCHAR));
  n = 0;

  while (*p && *p != '"') {
    if (*p == '\\') {
      p++;
      switch (*p) {
        case '"':  w[n++] = L'"';  break;
        case '\\': w[n++] = L'\\'; break;
        case '/':  w[n++] = L'/';  break;
        case 'b':  w[n++] = L'\b'; break;
        case 'f':  w[n++] = L'\f'; break;
        case 'n':  w[n++] = L'\n'; break;
        case 'r':  w[n++] = L'\r'; break;
        case 't':  w[n++] = L'\t'; break;
        case 'u':
        {
          ULONG code, lo;
          if (hexDigit(p[1]) > 0xF || hexDigit(p[2]) > 0xF || hexDigit(p[3]) > 0xF || hexDigit(p[4]) > 0xF)
            die(L"Corrupt continuation data file");
          code = (hexDigit(p[1]) << 12) | (hexDigit(p[2]) << 8) | (hexDigit(p[3]) << 4) | hexDigit(p[4]);
          p += 4;
          /* surrogate pair */
          if (code >= 0xD800 && code <= 0xDBFF && p[1] == '\\' && p[2] == 'u' &&
            hexDigit(p[3]) <= 0xF && hexDigit(p[4]) <= 0xF && hexDigit(p[5]) <= 0xF && hexDigit(p[6]) <= 0xF) {
            lo = (hexDigit(p[3]) << 12) | (hexDigit(p[4]) << 8) | (hexDigit(p[5]) << 4) | hexDigit(p[6]);
            if (lo >= 0xDC00 && lo <= 0xDFFF) {
              code = 0x10000 + ((code - 0xD800) << 10) + (lo - 0xDC00);
              p += 6;
            }
          }
          if (code >= 0x10000) {
            ULONG u = code - 0x10000;
            w[n++] = (WCHAR)(0xD800 + (u >> 10));
            w[n++] = (WCHAR)(0xDC00 + (u & 0x3FF));
          } else
            w[n++] = (WCHAR)code;
          break;
        }
        default:
          die(L"Corrupt continuation data file");
      }
      p++;
    } else if ((*p & 0x80) == 0) {
      w[n++] = (WCHAR)(BYTE)*p;
      p++;
    } else {
      /* UTF-8 writer not needed: all fields are ASCII by construction */
      /* UTF-8 decoding (just in case)
      ULONG code = 0;
      INT cont, nextra;
      UCHAR c0 = (UCHAR)*p;
      if ((c0 & 0xE0) == 0xC0) {
        nextra = 1; code = c0 & 0x1F;
      } else if ((c0 & 0xF0) == 0xE0) {
        nextra = 2; code = c0 & 0x0F;
      } else if ((c0 & 0xF8) == 0xF0) {
        nextra = 3; code = c0 & 0x07;
      } else
        */
      die(L"Corrupt continuation data file");
      /* UTF-8 writer not needed: all fields are ASCII by construction */
      /*
      for (cont = 0; cont < nextra; cont++) {
        p++;
        if (((UCHAR)*p & 0xC0) != 0x80)
          die(L"Corrupt continuation data file");
        code = (code << 6) | ((UCHAR)*p & 0x3F);
      }
      p++;
      if (code >= 0x10000) {
        ULONG u = code - 0x10000;
        w[n++] = (WCHAR)(0xD800 + (u >> 10));
        w[n++] = (WCHAR)(0xDC00 + (u & 0x3FF));
      } else
        w[n++] = (WCHAR)code;
      */
    }
  }
  w[n] = 0;
  *out = w;
  return p + 1;
}

/* Parse a quoted hex string into a byte buffer. */
static const CHAR *parseHexValue(const CHAR * p, BYTE * *out, SIZE_T * outLen) {
  SIZE_T len, i;
  BYTE *buf;

  p = skipWs(p);
  if (*p != '"')  die(L"Corrupt continuation data file");
  p++;
  len = 0;
  while (p[len] && p[len] != '"')
    len++;
  if (len == 0 || (len % 2) != 0)
    die(L"Corrupt continuation data file");
  buf = (BYTE *)HeapAlloc(GetProcessHeap(), 0, len / 2);
  for (i = 0; i < len / 2; i++) {
    UINT hi = hexDigit(p[2 * i]);
    UINT lo = hexDigit(p[2 * i + 1]);
    if (hi > 0xF || lo > 0xF)
      die(L"Corrupt continuation data file");
    buf[i] = (BYTE)((hi << 4) | lo);
  }
  *out = buf;
  *outLen = len / 2;
  return p + len + 1;
}