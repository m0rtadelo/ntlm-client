/**
 * Ambient declaration for the untyped js-md4 package
 */
declare module 'js-md4' {
  interface Md4Hash {
    /** Feeds data into the hash */
    update: (data: Buffer|string) => Md4Hash;
    /** Returns the digest (hex string by default) */
    digest: () => any;
  }
  const md4: {
    /** Creates a new Md4 hash instance */
    create: () => Md4Hash;
    [key: string]: any;
  };
  export default md4;
}
