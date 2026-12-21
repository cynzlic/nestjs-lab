import { Injectable } from '@nestjs/common';
import { RbacSnapshotService } from './rbac-snapshot.service';

@Injectable()
export class RbacHealthService {
  constructor(private readonly snapshots: RbacSnapshotService) {}

  async isReady(): Promise<boolean> {
    if (this.snapshots.isLoaded()) {
      return true;
    }
    try {
      await this.snapshots.current();
      return true;
    } catch {
      return false;
    }
  }
}
