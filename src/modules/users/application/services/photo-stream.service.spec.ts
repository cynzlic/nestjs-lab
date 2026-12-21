import { Readable } from 'stream';
import { PhotoStreamService } from './photo-stream.service';

async function collect(stream: Readable): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of stream) {
    chunks.push(chunk as Buffer);
  }
  return Buffer.concat(chunks);
}

function failingAfter(chunks: unknown[], message: string): Readable {
  let index = 0;
  return new Readable({
    objectMode: true,
    read() {
      if (index < chunks.length) {
        this.push(chunks[index]);
        index += 1;
        return;
      }
      this.destroy(new Error(message));
    },
  });
}

describe('PhotoStreamService', () => {
  const service = new PhotoStreamService();
  const onError = jest.fn();

  beforeEach(() => onError.mockReset());

  it('passes buffers within the cap and rejects empty or oversized ones', async () => {
    const body = Buffer.from('webp');
    await expect(service.prime(body, 4, onError)).resolves.toBe(body);
    await expect(service.prime(Buffer.alloc(0), 4, onError)).resolves.toBe(
      null,
    );
    await expect(service.prime(Buffer.alloc(5), 4, onError)).resolves.toBe(
      null,
    );
  });

  it('replays the first chunk and the rest of a healthy stream', async () => {
    const source = Readable.from([
      Buffer.from('RI'),
      'FF',
      new Uint8Array([1]),
    ]);
    const primed = await service.prime(source, 100, onError);
    expect(primed).toBeInstanceOf(Readable);
    await expect(collect(primed as Readable)).resolves.toEqual(
      Buffer.concat([Buffer.from('RIFF'), Buffer.from([1])]),
    );
    expect(onError).not.toHaveBeenCalled();
  });

  it.each([
    ['fails before the first chunk', failingAfter([], 'reset at host')],
    ['is empty', Readable.from([])],
    ['yields a non-byte chunk first', Readable.from([{ a: 1 }])],
    ['starts above the cap', Readable.from([Buffer.alloc(11)])],
  ])('returns null when the stream %s', async (_label, source) => {
    await expect(service.prime(source, 10, onError)).resolves.toBeNull();
    expect(source.destroyed).toBe(true);
  });

  it.each([
    ['fails after the first chunk', [Buffer.from('ab')]],
    ['exceeds the cap mid-stream', [Buffer.from('ab'), Buffer.alloc(20)]],
    ['yields a non-byte chunk later', [Buffer.from('ab'), { a: 1 }]],
  ])(
    'emits a generic error and reports it when the stream %s',
    async (_label, chunks) => {
      const primed = await service.prime(
        failingAfter(chunks, 'socket hang up at 10.0.0.5'),
        10,
        onError,
      );
      const failure = await collect(primed as Readable).catch(
        (error: unknown) => error,
      );
      expect(failure).toBeInstanceOf(Error);
      expect((failure as Error).message).toBe('photo stream failed');
      expect(onError).toHaveBeenCalledTimes(1);
    },
  );

  it('destroys the source when the consumer stops early', async () => {
    const source = new Readable({
      read() {
        this.push(Buffer.from('chunk'));
      },
    });
    const primed = (await service.prime(
      source,
      1_000_000,
      onError,
    )) as Readable;
    primed.destroy();
    await new Promise((resolve) => setImmediate(resolve));
    await new Promise((resolve) => setImmediate(resolve));
    expect(source.destroyed).toBe(true);
  });
});
