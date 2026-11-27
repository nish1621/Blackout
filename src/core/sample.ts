export const SAMPLE_TEXT = `Support ticket #88213 (priority: high)
Customer: Priya Nair <Priya.Nair@Example.com>, reached on +91 98765 43210
Follow-up sent to priya.nair@example.com from 192.168.4.27

KYC on file
  Aadhaar: 2345 6789 0124
  PAN: ABCPE1234F
  Card: 4111 1111 1111 1111 (Visa)

Looks like PII but is not (should stay visible)
  Card typo:      4111 1111 1111 1112   (fails Luhn)
  Aadhaar typo:   2345 6789 0123        (fails Verhoeff)
  Bad IP:         999.300.1.1
  Order number:   ORD-2024-1234567
  Phone-like ID:  1234567890
  Version:        build 2.14.0 on Node 20.11

Escalated by ops@corp.io via 2001:db8:85a3::8a2e:370:7334
Backup contact: 9876543210`;
