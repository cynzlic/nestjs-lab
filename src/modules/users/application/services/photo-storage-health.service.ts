import { Inject, Injectable } from '@nestjs/common';
import {
  PHOTO_STORAGE_PORT,
  type PhotoStoragePort,
} from '@/modules/users/application/ports/photo-storage.port';

@Injectable()
export class PhotoStorageHealthService {
  constructor(
    @Inject(PHOTO_STORAGE_PORT)
    private readonly storage: PhotoStoragePort,
  ) {}

  async isHealthy(): Promise<boolean> {
    try {
      return await this.storage.isHealthy();
    } catch {
      return false;
    }
  }
}
