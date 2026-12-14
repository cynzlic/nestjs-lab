import { ServiceUnavailableException } from '@nestjs/common';
import type { DataSource } from 'typeorm';
import { RoleQueryService } from './role-query.service';

function setup(find: jest.Mock) {
  const dataSource = {
    getRepository: () => ({ find }),
  } as unknown as DataSource;
  return new RoleQueryService(dataSource);
}

describe('RoleQueryService', () => {
  it('returns the role names currently assigned in the database', async () => {
    const find = jest
      .fn()
      .mockResolvedValue([
        { role: { name: 'user' } },
        { role: { name: 'admin' } },
      ]);

    await expect(setup(find).findRoleNames('user-1')).resolves.toEqual([
      'user',
      'admin',
    ]);
    expect(find).toHaveBeenCalledWith({
      where: { userId: 'user-1' },
      relations: { role: true },
    });
  });

  it('maps a database outage to 503', async () => {
    const find = jest
      .fn()
      .mockRejectedValue(
        Object.assign(new Error('down'), { code: 'ECONNREFUSED' }),
      );
    await expect(setup(find).findRoleNames('user-1')).rejects.toThrow(
      ServiceUnavailableException,
    );
  });

  it('rethrows unrelated errors unchanged', async () => {
    const bug = new TypeError('bug');
    await expect(
      setup(jest.fn().mockRejectedValue(bug)).findRoleNames('user-1'),
    ).rejects.toBe(bug);
  });
});
