import type { Readable } from 'stream';

export const PHOTO_STORAGE_PORT = Symbol('PHOTO_STORAGE_PORT');

export type PhotoReadResult =
  | { readonly status: 'found'; readonly body: Readable | Buffer }
  | { readonly status: 'not_found' }
  | { readonly status: 'unavailable' };

export type PhotoDeleteResult =
  | { readonly status: 'deleted' }
  | { readonly status: 'unavailable' };

export interface PhotoStoragePort {
  read(key: string): Promise<PhotoReadResult>;
  delete(key: string): Promise<PhotoDeleteResult>;
  isHealthy(): Promise<boolean>;
}
