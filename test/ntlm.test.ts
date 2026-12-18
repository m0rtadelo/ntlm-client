import os from 'os';
import crypto from 'crypto';
import {
  NTLMFLAG_NEGOTIATE_OEM, NTLMFLAG_NEGOTIATE_NTLM2_KEY, NTLMFLAG_NEGOTIATE_TARGET_INFO,
  NTLMFLAG_REQUEST_TARGET,
} from '../src/flags';
import { createBasicMessage, createType1Message, createType3Message, decodeType2Message } from '../src/ntlm';
import { createNTLMHash, createNTLMv2Hash, createPseudoRandomValue } from '../src/hash';

const SIGNATURE = 'NTLMSSP\0';

/**
 * Builds a synthetic type 2 message (base64 string) for testing
 * @param flags the negotiation flags
 * @param targetName the target name
 * @param domainName the domain name inside the target info block
 * @return the base64 type 2 message
 */
function buildType2Message(flags:number, targetName:string, domainName?:string): string {
  const encoding = (flags & NTLMFLAG_NEGOTIATE_OEM) ? 'ascii' : 'ucs2';
  const nameLen = targetName.length * (encoding === 'ascii' ? 1 : 2);
  const nameOffset = 88;
  let infoLen = 0;
  if (flags & NTLMFLAG_NEGOTIATE_TARGET_INFO) {
    // one DOMAIN block + terminator block
    infoLen = 4 + (domainName ? (4 + domainName.length * 2) : 0) + 4;
  }
  const buf = Buffer.alloc(nameOffset + nameLen + infoLen);
  buf.write(SIGNATURE, 0, 'ascii');
  buf.writeUInt32LE(2, 8);
  buf.writeUInt16LE(nameLen, 12);
  buf.writeUInt16LE(nameLen, 14);
  buf.writeUInt32LE(nameOffset, 16);
  buf.writeUInt32LE(flags, 20);
  Buffer.from('12345678', 'ascii').copy(buf, 24);
  if (flags & NTLMFLAG_NEGOTIATE_TARGET_INFO) {
    const infoOffset = nameOffset + nameLen;
    buf.writeUInt16LE(infoLen, 40);
    buf.writeUInt16LE(infoLen, 42);
    buf.writeUInt32LE(infoOffset, 44);
    let pos = infoOffset;
    if (domainName) {
      buf.writeUInt16LE(2, pos); // DOMAIN block
      buf.writeUInt16LE(domainName.length * 2, pos + 2);
      pos += 4;
      buf.write(domainName, pos, encoding);
      pos += domainName.length * 2;
    }
    buf.writeUInt16LE(0, pos); // terminator block
  }
  buf.write(targetName, nameOffset, encoding);
  return buf.toString('base64');
}

describe('ntlm protocol tests', () => {
  describe('createBasicMessage', () => {
    it('should build a base64 user:pwd credential', () => {
      expect(createBasicMessage('user', 'pwd')).toBe('Basic ' + Buffer.from('user:pwd').toString('base64'));
    });
  });

  describe('createType1Message', () => {
    it('should use hostname as default workstation and empty domain', () => {
      const buf = Buffer.from(createType1Message().substring(5), 'base64');
      expect(buf.toString('ascii', 0, 8)).toBe(SIGNATURE);
      expect(buf.readUInt32LE(8)).toBe(1);
      expect(buf.readUInt32LE(12)).toBe(
          NTLMFLAG_NEGOTIATE_OEM | NTLMFLAG_REQUEST_TARGET |
          (1 << 9) | (1 << 19) | (1 << 15));
      // empty domain (len 0), workstation buffer at offset 24: length matches hostname
      expect(buf.readUInt16LE(16)).toBe(0);
      expect(buf.readUInt16LE(24)).toBe(os.hostname().length);
      expect(buf.toString('ascii', 32, 32 + os.hostname().length)).toBe(os.hostname());
    });

    it('should include custom workstation and domain', () => {
      const buf = Buffer.from(createType1Message('MYWS', 'MYDOM').substring(5), 'base64');
      expect(buf.readUInt16LE(16)).toBe(5); // domain length
      expect(buf.readUInt32LE(20)).toBe(32); // domain offset
      expect(buf.toString('ascii', 32, 37)).toBe('MYDOM');
      expect(buf.readUInt16LE(24)).toBe(4); // workstation length
      expect(buf.readUInt32LE(28)).toBe(37); // workstation offset
      expect(buf.toString('ascii', 37, 41)).toBe('MYWS');
    });
  });

  describe('decodeType2Message', () => {
    it('should decode a v2 message with target info (ucs2)', () => {
      const flags = NTLMFLAG_NEGOTIATE_NTLM2_KEY | NTLMFLAG_REQUEST_TARGET | NTLMFLAG_NEGOTIATE_TARGET_INFO;
      const msg = decodeType2Message('NTLM ' + buildType2Message(flags, 'DOM', 'testdom'));
      expect(msg.version).toBe(2);
      expect(msg.encoding).toBe('ucs2');
      expect(msg.challenge).toEqual(Buffer.from('12345678'));
      expect(msg.targetName).toBe('DOM');
      expect(msg.targetInfo.parsed.DOMAIN).toBe('testdom');
      expect(msg.targetInfo.buffer.length).toBe(4 + 4 + 14 + 4);
    });

    it('should decode a v1 message without target info (ascii)', () => {
      const msg = decodeType2Message(buildType2Message(NTLMFLAG_NEGOTIATE_OEM, 'SRV'));
      expect(msg.version).toBe(1);
      expect(msg.encoding).toBe('ascii');
      expect(msg.targetName).toBe('SRV');
      expect(msg.targetInfo).toBeUndefined();
    });

    it('should accept an object with a www-authenticate header', () => {
      const str = buildType2Message(NTLMFLAG_NEGOTIATE_OEM, 'SRV');
      const msg = decodeType2Message({ headers: { 'www-authenticate': 'NTLM ' + str } });
      expect(msg.targetName).toBe('SRV');
    });

    it('should reject invalid messages', () => {
      expect(() => decodeType2Message(undefined)).toThrow('Invalid argument');
      expect(() => decodeType2Message({})).toThrow('Invalid argument');
      expect(() => decodeType2Message('NOTLM bogus')).toThrow('Invalid message signature');
      const wrongType = Buffer.from(buildType2Message(NTLMFLAG_NEGOTIATE_OEM, 'X'), 'base64');
      wrongType.writeUInt32LE(1, 8);
      expect(() => decodeType2Message(wrongType.toString('base64'))).toThrow('Invalid message type');
    });
  });

  describe('createType3Message', () => {
    const flags = NTLMFLAG_NEGOTIATE_NTLM2_KEY | NTLMFLAG_REQUEST_TARGET | NTLMFLAG_NEGOTIATE_TARGET_INFO;

    it('should build a v2 type3 message with consistent security buffers', () => {
      const t2 = decodeType2Message('NTLM ' + buildType2Message(flags, 'DOM', 'testdom'));
      const buf = Buffer.from(createType3Message(t2, 'user', 'pwd', 'MYWS', 'DOM').substring(5), 'base64');
      expect(buf.toString('ascii', 0, 8)).toBe(SIGNATURE);
      expect(buf.readUInt32LE(8)).toBe(3);
      expect(buf.readUInt32LE(60)).toBe(flags);
      // LMv2 response (24 bytes) then NTLMv2 response (48 + target info)
      expect(buf.readUInt16LE(12)).toBe(24);
      expect(buf.readUInt32LE(16)).toBe(64);
      expect(buf.readUInt16LE(20)).toBe(48 + t2.targetInfo.buffer.length);
      // user and workstation names present in the payload
      const userOffset = buf.readUInt32LE(40);
      expect(buf.toString('ucs2', userOffset, userOffset + 8)).toBe('user');
      const wsOffset = buf.readUInt32LE(48);
      expect(buf.toString('ucs2', wsOffset, wsOffset + 8)).toBe('MYWS');
    });

  it('should fail with a helpful error for v1 when DES is unavailable (OpenSSL 3)', () => {
    let desAvailable = true;
    try {
      crypto.createCipheriv('DES-ECB', Buffer.alloc(8), '');
    } catch {
      desAvailable = false;
    }
    const t2 = decodeType2Message(buildType2Message(NTLMFLAG_NEGOTIATE_OEM, 'SRV'));
    if (desAvailable) {
      // pre-OpenSSL 3 environments can still build v1 tokens
      expect(() => createType3Message(t2, 'user', 'pwd')).not.toThrow();
      return;
    }
    try {
      createType3Message(t2, 'user', 'pwd');
    } catch (error) {
      expect((error as any).message).toMatch(/legacy DES cipher/);
      return;
    }
    fail('expected a DES availability error');
  });
  });

  describe('hash helpers', () => {
    it('createNTLMHash should match the MD4 vector of the empty string', () => {
      expect(createNTLMHash('').toString('hex')).toBe('31d6cfe0d16ae931b73c59d7e0c089c0');
    });

    it('createNTLMv2Hash should match an HMAC-MD5 computation', () => {
      const ntlmHash = createNTLMHash('pwd');
      const expected = crypto.createHmac('md5', ntlmHash)
          .update(Buffer.from('USERDOM', 'ucs2')).digest();
      expect(createNTLMv2Hash(ntlmHash, 'user', 'DOM')).toEqual(expected);
    });

    it('createPseudoRandomValue should return the requested hex length', () => {
      expect(createPseudoRandomValue(16)).toMatch(/^[0-9a-f]{16}$/);
    });
  });
});