import {
  findTrustedOriginProblems,
  isExactOrigin,
  parseTrustedOrigins,
  toOrigin,
} from './origins';

describe('origins', () => {
  it('parses a comma-separated list', () => {
    expect(parseTrustedOrigins(' https://a.test , ,https://b.test')).toEqual([
      'https://a.test',
      'https://b.test',
    ]);
    expect(parseTrustedOrigins(undefined)).toEqual([]);
  });

  it('extracts origins', () => {
    expect(toOrigin('https://a.test/path?q=1')).toBe('https://a.test');
    expect(toOrigin('not a url')).toBeNull();
  });

  it.each([
    ['https://app.example.com', true],
    ['http://localhost:4200', true],
    ['*', false],
    ['https://*.example.com', false],
    ['https://app.example.com/', false],
    ['https://app.example.com/path', false],
    ['app.example.com', false],
    ['file:///etc/passwd', false],
    ['null', false],
  ])('isExactOrigin(%p) === %p', (value, expected) => {
    expect(isExactOrigin(value)).toBe(expected);
  });

  it('reports every non-exact entry', () => {
    expect(
      findTrustedOriginProblems('https://ok.test,*,https://bad.test/'),
    ).toEqual(['*', 'https://bad.test/']);
  });
});
