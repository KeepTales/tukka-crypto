export type CryptoErrorCode =
  | 'invalid_input'
  | 'malformed'
  | 'unsupported_version'
  | 'unsupported_algorithm'
  | 'decryption_failed';

/**
 * The only error type this package throws. Messages never contain key material,
 * plaintext or passwords, so they are safe to log.
 */
export class CryptoError extends Error {
  readonly code: CryptoErrorCode;

  constructor(code: CryptoErrorCode, message: string) {
    super(message);
    this.name = 'CryptoError';
    this.code = code;
  }
}
