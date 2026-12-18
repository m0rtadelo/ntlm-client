import net from 'net';
import { NtlmClient } from '../src';
import { IResult } from '../src/fetch.interface';
const express = require('express');
const tough = require('tough-cookie');

const app = express();
let client: NtlmClient;
const PORT = Number(process.env.TEST_PORT) || 3082;

app.get('/start', (req: any, res: any) => {
  res.redirect(302, '/final');
});
app.get('/final', (req: any, res: any) => {
  res.send('final destination');
});
app.get('/set-cookie', (req: any, res: any) => {
  res.setHeader('set-cookie', 'session=xzy; Path=/');
  res.send('cookie set');
});
app.get('/cookie-echo', (req: any, res: any) => {
  res.setHeader('content-type', 'text/plain');
  res.send(req.headers.cookie || '');
});

// raw server that closes the socket mid-response (issue #2/#8 regression)
const rawServer = net.createServer((sock: any) => {
  sock.write('HTTP/1.1 200 OK\r\ncontent-length: 100\r\n\r\npartial-data');
  setTimeout(() => sock.destroy(), 50);
});

const server = app.listen(PORT);

describe('integration tests', () => {
  beforeAll((done) => {
    rawServer.listen(PORT + 1, done);
  });
  beforeEach(() => {
    client = new NtlmClient();
  });
  afterAll((done) => {
    server.close(() => rawServer.close(done));
  });

  it('should follow a real redirect', async () => {
    const response:IResult = await client.request(`http://localhost:${PORT}/start`);
    expect(response.status).toBe(200);
    expect(response.body).toBe('final destination');
    expect(response.options.url).toBe(`http://localhost:${PORT}/final`);
  });

  it('should not follow a redirect when disableRedirect is enabled', async () => {
    const response:IResult = await client.request({
      url: `http://localhost:${PORT}/start`,
      disableRedirect: true,
    });
    expect(response.status).toBe(302);
    expect(response.options.url).toBe(`http://localhost:${PORT}/start`);
  });

  it('should propagate cookies captured in the jar between requests', async () => {
    const first:IResult = await client.request({
      url: `http://localhost:${PORT}/set-cookie`,
      tough,
    });
    expect(first.status).toBe(200);
    const second:IResult = await client.request(`http://localhost:${PORT}/cookie-echo`);
    expect(second.body).toBe('session=xzy');
  });

  it('should reject when the connection closes before the response ends', async () => {
    let error: any;
    try {
      await client.request(`http://localhost:${PORT + 1}/truncated`);
    } catch (e) {
      error = e;
    }
    expect(error).toBeDefined();
    // newer node emits 'close' without 'end' (our message); older node
    // destroys the socket and surfaces a raw ECONNRESET/aborted error
    expect(String(error.message || error)).toMatch(/connection closed before the end|ECONNRESET|aborted/i);
  });
});