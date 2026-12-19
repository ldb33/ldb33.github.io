### Workshop Breakroom
---

The North Pole Mainframe is a web application with a landing page, and a single endpoint `/admin` which returns a `403 Forbidden`.

<img src="/workshop_breakroom/frontpage.png" alt="Front page of the application" width="600">
_Front page of the application_

The description for this challenge hinted at an authentication bypass.
Looking at the source code, we can tell that this is a **NextJS** application.

<img src="/workshop_breakroom/source_code.png" alt="Looking at source code Firefox in devtools" width="800">
_Looking at source code Firefox in devtools_

There is nothing to really go off here, so my hunch is that the solution has to be ([CVE-2025-29927](https://nvd.nist.gov/vuln/detail/cve-2025-29927){:target="_blank"}) which is an authorization bypass vulnerability in NextJS middleware.

Looking at the Firefox extension **Wappalyzer**, we see that it identifies the NextJS version as 15.2.2 which falls in the range of vulnerable NextJS versions.

<img src="/workshop_breakroom/wappalyzer.png" alt="NextJS version in Wappalyzer" width="400">
_NextJS version in Wappalyzer_

I don't know the details of this vulnerability, but it has to do with how NextJS trusts and handles the `x-middleware-subrequest` http header. An attacker can add the header themselves and bypass authentication. In [this](https://projectdiscovery.io/blog/nextjs-middleware-authorization-bypass){:target="_blank"} blog we can read about the vulnerability, and see that the value of the header should be `middleware:middleware:middleware:middleware:middleware` for NextJS versions 13.2.0 and later.

We make a request to **/admin**, send the request to repeater, add the header, and send the request.

<img src="/workshop_breakroom/bypass.png" alt="Requesting /admin with the middleware header in burpsuite repeater" width="800">
_Requesting /admin with the middleware header in burpsuite repeater_

Flag: `O24{n3xt_m1ddl3w4r3_byp455}`