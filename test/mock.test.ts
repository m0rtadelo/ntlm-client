import { NtlmClient } from '../src';
import { IResult } from '../src/fetch.interface';
const express = require('express');
const bodyParser = require('body-parser');
const ntlm = require('express-ntlm');
const tough = require('tough-cookie');

const app = express();
let client: NtlmClient;

app.use(bodyParser.json());

// echoes back the received cookie header, no NTLM protection (issue #9)
app.get('/cookie-echo', (req: any, res: any) => {
  res.setHeader('content-type', 'text/plain');
  res.send(req.headers.cookie || '');
});

const authenticateUser = (req: any, res: any, next: any) => {
  if (req.ntlm && req.ntlm.UserName && req.ntlm.UserName === 'user') {
    req.user = { username: req.ntlm.UserName };
    next();
  } else {
    res.status(401).json({ message: 'NTLM authentication failed' });
  }
};

app.use(ntlm());

app.get('/', authenticateUser, (req: any, res: any) => {
  res.send(`Authenticated Successfully! Welcome ${req.user.username}`);
});

// chunked response (no content-length) to verify full body download (issue #8/#10)
app.get('/chunked', authenticateUser, (req: any, res: any) => {
  res.setHeader('content-type', 'text/plain');
  res.write('AAAA'.repeat(100) + '-');
  setTimeout(() => res.write('BBBB'.repeat(100)), 20);
  setTimeout(() => res.end('CCCC-END'), 40);
});

const PORT = process.env.PORT || 3081;
const server = app.listen(PORT, () => {
  console.log(`Server is running on port ${PORT}`);
});

describe('mock test', () => {
  beforeEach(() => {
    client = new NtlmClient();
  });
  afterAll(() => {
    server.close(() => {
    });
  });
  it('should work with real server (correct username)', async () => {
    const response:IResult = await client.request(`http://localhost:${PORT}`, 'user', 'pwd');
    expect(response.status).toBe(200);
  });
  it('should work with real server (incorrect username)', async () => {
    const response:IResult = await client.request(`http://localhost:${PORT}`, 'baduser', 'pwd');
    expect(response.status).toBe(401);
  });
  it('should download the full chunked response body', async () => {
    const response:IResult = await client.request(`http://localhost:${PORT}/chunked`, 'user', 'pwd');
    const expected = 'AAAA'.repeat(100) + '-' + 'BBBB'.repeat(100) + 'CCCC-END';
    expect(response.status).toBe(200);
    expect(response.body).toBe(expected);
  });
  it('should send a request with a plain cookie header (no auth)', async () => {
    const response:IResult = await client.request({
      url: `http://localhost:${PORT}/cookie-echo`,
      headers: { cookie: 'session=abc123' },
    });
    expect(response.status).toBe(200);
    expect(response.body).toBe('session=abc123');
  });
  it('should reuse a user provided cookie jar', async () => {
    const cookieJar = new tough.CookieJar();
    cookieJar.setCookieSync(tough.Cookie.parse('session=jar456'), `http://localhost:${PORT}/`);
    const response:IResult = await client.request({
      url: `http://localhost:${PORT}/cookie-echo`,
      tough,
      cookieJar,
    });
    expect(response.status).toBe(200);
    expect(response.body).toBe('session=jar456');
  });
});
