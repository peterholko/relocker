import { describe, expect, it } from "vitest";

import { readCertificate } from "../src/lib/certificates.js";

// Made with OpenSSL for these tests (no private key is kept):
//   openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -days 397 \
//     -subj "/O=Example Org/CN=example.com" -addext "subjectAltName=DNS:example.com,DNS:www.example.com,IP:127.0.0.1"
//   openssl req -x509 -newkey rsa:2048 -days 10000 -subj "/CN=Long Lived Root"
// `openssl x509 -noout -enddate` reports the expiries checked below.
const EC = `-----BEGIN CERTIFICATE-----
MIIBuzCCAWGgAwIBAgIUTK+kIMfcX9CKBa8ZxzBC7GTArsYwCgYIKoZIzj0EAwIw
LDEUMBIGA1UECgwLRXhhbXBsZSBPcmcxFDASBgNVBAMMC2V4YW1wbGUuY29tMB4X
DTI2MTEyNjIzMTE1MloXDTI3MTIyODIzMTE1MlowLDEUMBIGA1UECgwLRXhhbXBs
ZSBPcmcxFDASBgNVBAMMC2V4YW1wbGUuY29tMFkwEwYHKoZIzj0CAQYIKoZIzj0D
AQcDQgAEEO0M0QIKKbMbyudMl/pXQzVSb5VZ68l9fQALFi6H6GA7980wPSGGNdM1
vmOnKZ2SM8Kb0SistioCGJvh2jyw+KNhMF8wHQYDVR0OBBYEFJ6TF9z3LsR1GZVE
KUwVVNC6M0lYMA8GA1UdEwEB/wQFMAMBAf8wLQYDVR0RBCYwJIILZXhhbXBsZS5j
b22CD3d3dy5leGFtcGxlLmNvbYcEfwAAATAKBggqhkjOPQQDAgNIADBFAiEA4C+J
yftEaNmUbWgQ+y3wEn3sGsI0zl1O0b+n2NDu7GwCIGGY7xMwTJLuNQrRONY1wMI9
pVfXOQao6bhleFHhQoql
-----END CERTIFICATE-----`;

const RSA = `-----BEGIN CERTIFICATE-----
MIIC9jCCAd6gAwIBAgIUR96JO/eZpFNKbOuG+vWuDeK4TdMwDQYJKoZIhvcNAQEL
BQAwGjEYMBYGA1UEAwwPTG9uZyBMaXZlZCBSb290MCAXDTI2MTEyNjIzMTE1MloY
DzIwNTQwNDEzMjMxMTUyWjAaMRgwFgYDVQQDDA9Mb25nIExpdmVkIFJvb3QwggEi
MA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQDQ5drCjYkEiUWg883tJIx9Offv
3po2QrczbipO+bofNI7cfXpGY589h8YkowZ56Lf1k0V7BwkFr4wpM24WfoD1Qf4p
9aVDywQ9z7aiez9sifrQELnYVcKDvBKVryQ9ooPkUo5evAG8ZIhK3nKLO+u1mB4c
3ak3yCzqLe530pRfCeA435upKakIToavvrxMuFgrZUEZtiDanpq9/fCO9kIGxKDW
V0HkKv3vrCoCQTO3AMORIa2zzItbVe752M3uBOeohJkUoDRJZ77Y2Zvp7/TCHbv0
tGAxZZErl3xjoaCaenbtPDM/ZbmlSOK7SzzBLIj4Wh3ElkvZlCEsKJaxRA4jAgMB
AAGjMjAwMB0GA1UdDgQWBBSLYhKpiZq6VOl/xTZjLAz235mUHTAPBgNVHRMBAf8E
BTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQDHCFf85KHCqeux+l2/lmpG37hiC2B/
h5wYAnDXcTjxBprksAqgDVE3LEOQoez8rMXIipChRzdTZOjbzRBK41OD+EZ4MT6Y
620uSvMRD5BgpI8faxnWsgZc0LFdtt8EuBUvQJsOIAEFhc9Zs9JWme6A1V/mU/A0
ANQ9/FBw9ysAiWhRI7cpaUvv+YYZfJSoXlXQ2zRgot830bh7RbMWhzq5lJflhYwN
um/v65HE0NHtK8kgklfhcbMOBcgV8zf8TDtrAHL8fNZdE9kkDTGxxG4pUUueG0Yl
XJ5rx6BCppA2ZyGWydNiNZxleH4+QKME0r14XLQmwZM57dlFcd8YiWyn
-----END CERTIFICATE-----`;

describe("reading certificates", () => {
  it("reads the common name, DNS names and a UTCTime expiry", () => {
    const info = readCertificate(`Some text before\n${EC}\nand after`);
    expect(info).toEqual({
      commonName: "example.com",
      dnsNames: ["example.com", "www.example.com"],
      notAfter: new Date("2027-12-28T23:11:52Z")
    });
  });

  it("reads a GeneralizedTime expiry after 2049, and a certificate without names", () => {
    expect(readCertificate(RSA)).toEqual({ commonName: "Long Lived Root", dnsNames: [], notAfter: new Date("2054-04-13T23:11:52Z") });
  });

  it("returns null for anything it can't read, without throwing", () => {
    for (const text of ["", "not a certificate", "-----BEGIN CERTIFICATE-----\nAA\n-----END CERTIFICATE-----", EC.replace(/[A-Za-z]{20}/u, "!!!!")]) {
      expect(readCertificate(text)).toBeNull();
    }
    const truncated = EC.split("\n");
    truncated.splice(3, 4);
    expect(readCertificate(truncated.join("\n"))).toBeNull();
  });
});
