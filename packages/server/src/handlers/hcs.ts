import type { Subscriber, AppStore } from '../store/types.js';
import { ReturnCode } from '../protocol/return-codes.js';
import { parseXml } from '../protocol/xml-parser.js';
import { validateXml } from '../protocol/xml-validator.js';

export function handleHcs(
  rawContent: string,
  subscriber: Subscriber,
  store: AppStore,
): ReturnCode {
  // The XSD fixes the element order (Auth, Enc, Sig): reject documents that break it.
  try {
    validateXml(rawContent, 'request');
  } catch {
    return ReturnCode.EBICS_INVALID_ORDER_DATA_FORMAT;
  }

  const doc = parseXml(rawContent);

  const sigVersion = extractText(doc, 'SignatureVersion');
  const authVersion = extractText(doc, 'AuthenticationVersion');
  const encVersion = extractText(doc, 'EncryptionVersion');

  // Look up each cert by its parent element: the XSD order is Auth, Enc, Sig.
  const sigCert = extractCert(doc, 'SignaturePubKeyInfo');
  const authCert = extractCert(doc, 'AuthenticationPubKeyInfo');
  const encCert = extractCert(doc, 'EncryptionPubKeyInfo');

  if (!sigCert || !authCert || !encCert) {
    return ReturnCode.EBICS_INVALID_ORDER_DATA_FORMAT;
  }

  store.updateSubscriberKeys(subscriber.partnerId, subscriber.userId, {
    signatureVersion: sigVersion,
    signatureCertificate: sigCert,
    authenticationVersion: authVersion,
    authenticationCertificate: authCert,
    encryptionVersion: encVersion,
    encryptionCertificate: encCert,
  });

  store.logActivity({
    eventType: 'key_rotation',
    partnerId: subscriber.partnerId,
    userId: subscriber.userId,
    orderType: 'HCS',
    resultCode: ReturnCode.EBICS_OK,
  });

  return ReturnCode.EBICS_OK;
}

function extractText(doc: any, localName: string): string | undefined {
  const elements = doc.getElementsByTagNameNS('*', localName);
  if (elements.length > 0) return elements.item(0)?.textContent?.trim() ?? undefined;
  return undefined;
}

function extractCert(doc: any, parentName: string): string | undefined {
  const parent = doc.getElementsByTagNameNS('*', parentName).item(0);
  const cert = parent?.getElementsByTagNameNS('http://www.w3.org/2000/09/xmldsig#', 'X509Certificate').item(0);
  return cert?.textContent?.replace(/\s/g, '') || undefined;
}
