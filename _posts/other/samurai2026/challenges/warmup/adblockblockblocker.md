### Adblockblockblocker
---

The challenge page is full with layer after layer of ads. If we use ublock or open devtools to start removing ad elements, a message from AdShield pops up and restores them. Seemingly, we cannot get through the ads.

<img src="/adblockblockblocker/adshield.png" alt="Front page littered with ads" width="800">
_Front page littered with ads_

If we look at the debugger in devtools, we find that `vendor.js` is the script that is responsible for putting the ads back.

<img src="/adblockblockblocker/vendors.png" alt="Firefox devtools debugger showing malicious script vendor.js" width="800">
_Firefox devtools debugger showing malicious script vendor.js_

My solution was to just not load `vendor.js`, then we could remove all the ads. The first step is to enable intercept in burpsuite and refresh the page with `SHIFT+CTRl+R`. Then we make sure to intercept the response to the request before we forward it.

<img src="/adblockblockblocker/intercept_response.png" alt="Making sure to intercept response in burpsuite" width="800">
_Making sure to intercept response in burpsuite_

We need to remove the script tags that load `vendor.js` from the response before forwarding it and turning off intercept.

<img src="/adblockblockblocker/remove_vendor.png" alt="Removing the vendor script from the http response in burpsuite" width="800">
_Removing the vendor script from the http response in burpsuite_

We are now free to zap away with ublock origin, and the ads won't reappear. You can also open dev tools inspector and remove the elements from there.

When we arrive at the very last remaining ad, we get the flag in form of a md5 hash.

<img src="/adblockblockblocker/flag.png" alt="The last ad showing us how to get the flag" width="800">
_The last ad showing us how to get the flag_

We can use the pre-computed lookup tables from crackstation.net to instantly see that the value of the md5 hash is `letmein`

<img src="/adblockblockblocker/crackstation.png" alt="Looking up the hash on crackstation.net" width="800">
_Looking up the hash on crackstation.net_

Flag: `O24{letmein}`