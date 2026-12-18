import { Fetch } from './fetch';
import { IOptionsHTTP, IOptionsHTTPS, IResult } from './fetch.interface';
import { log } from './utils';
/**
 * NTLM Client to request protected content over http(s)
 */
export class NtlmClient {
  private tough?: any;
  private cookie?: any;
  private cookieJar?: any;
  /**
   * Request a url (with Basic or NTLM authentication if required)
   * @param url the http(s) url to request from
   * @param [user] param
   * @param [pwd] param
   * @param [workstation] param
   * @param [domain] param
   * @param [options] object
   * @return response
   */
  public async request(
      url:string|IOptionsHTTP|IOptionsHTTPS, user:string='', pwd:string='', workstation?:string,
      domain?:string, options?: IOptionsHTTP|IOptionsHTTPS,
  ): Promise<IResult> {
    log({ name: 'request' }, options || { debug: (url as any).debug }, 'init request');
    return Fetch.request(this.setOptions(url, user, pwd, workstation, domain, options));
  }
  /**
   * Sets the options (on a copy, never mutating the user provided object)
   * @param url param
   * @param user param
   * @param pwd param
   * @param [workstation] param
   * @param [domain] param
   * @param [options] param
   * @return the options object
   */
  private setOptions(
      url:string|IOptionsHTTP|IOptionsHTTPS, user:string, pwd:string,
      workstation?:string, domain?:string, options?: IOptionsHTTP|IOptionsHTTPS,
  ): IOptionsHTTP|IOptionsHTTPS {
    // shallow clone to avoid mutating the object provided by the user
    const opts = Object.assign({}, options, typeof url === 'string' ? {} : url) as IOptionsHTTP|IOptionsHTTPS;
    if (typeof url === 'string') {
      opts.url = url;
    }
    opts.user = user;
    opts.pwd = pwd;
    opts.workstation = workstation;
    opts.domain = domain;
    opts.method = opts.method || 'GET';
    opts.headers = opts.headers || {};
    opts.requests = 0;
    this.tough = opts.tough || this.tough;
    if (opts.cookieJar) {
      // reuse a user provided cookie jar to continue an existing session
      this.cookieJar = opts.cookieJar;
      this.cookie = this.tough?.Cookie || this.cookie;
    } else if (opts.tough) {
      log({ name: 'setOptions' }, opts, 'tough-cookie detected, using this cookie jar...');
      this.cookie = this.tough.Cookie;
      this.cookieJar = new this.tough.CookieJar();
    }
    opts.cookie = this.cookie;
    opts.cookieJar = this.cookieJar;
    log({ name: 'setOptions' }, opts, 'options setted!');
    return opts;
  }
}
