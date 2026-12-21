import { promises as fs } from 'fs';
import { resolve, sep } from 'path';
import type {
  PhotoDeleteResult,
  PhotoReadResult,
  PhotoStoragePort,
} from '@/modules/users/application/ports/photo-storage.port';
import { isSafePhotoKey } from '@/modules/users/domain/policies/photo-key.policy';

function isMissingFile(error: unknown): boolean {
  return (
    typeof error === 'object' &&
    error !== null &&
    (error as { code?: unknown }).code === 'ENOENT'
  );
}

export class FsPhotoStorage implements PhotoStoragePort {
  private readonly root: string;

  constructor(
    root: string,
    private readonly maxBytes: number,
  ) {
    this.root = resolve(root);
  }

  async read(key: string): Promise<PhotoReadResult> {
    const path = this.pathOf(key);
    if (path === null) {
      return { status: 'unavailable' };
    }
    try {
      const stats = await fs.stat(path);
      if (!stats.isFile() || stats.size > this.maxBytes) {
        return { status: 'unavailable' };
      }
      return { status: 'found', body: await fs.readFile(path) };
    } catch (error) {
      return isMissingFile(error)
        ? { status: 'not_found' }
        : { status: 'unavailable' };
    }
  }

  async delete(key: string): Promise<PhotoDeleteResult> {
    const path = this.pathOf(key);
    if (path === null) {
      return { status: 'deleted' };
    }
    try {
      await fs.unlink(path);
      return { status: 'deleted' };
    } catch (error) {
      return isMissingFile(error)
        ? { status: 'deleted' }
        : { status: 'unavailable' };
    }
  }

  async isHealthy(): Promise<boolean> {
    try {
      return (await fs.stat(this.root)).isDirectory();
    } catch {
      return false;
    }
  }

  private pathOf(key: string): string | null {
    if (!isSafePhotoKey(key)) {
      return null;
    }
    const path = resolve(this.root, key);
    return path.startsWith(this.root + sep) ? path : null;
  }
}
