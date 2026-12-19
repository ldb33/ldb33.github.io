### Santas Wishlist Registry
---

In this challenge our goal is to access Santa's secret records. 

<img src="/santas_wishlist_registry/front_page.png" alt="Front page of Santa's Wishlist Registry" width="600">
_Front page of Santa's Wishlist Registry_

On the frontpage we can enter our name to check against Santa's list.

When we do, we notice that our name is encoded using emojis.

<img src="/santas_wishlist_registry/entered_name.png" alt="After entering our name on the front page" width="600">
_After entering our name on the front page_

We can enter our wish, I entered "flag" and pressed "Send to Santa".

<img src="/santas_wishlist_registry/entered_wish.png" alt="After making our wish" width="600">
_After making our wish_

There is a parameter called `list` with the value `wishlist.txt` in the URL, so here I was thinking about **Local File Inclusion** (LFI) to access another file than `wishlist.txt`.

To test LFI, we typically use world-readable files like `/etc/passwd` on Linux systems. World-readable means that all users have sufficient permission to read that file. If we tried to read a file that we don't have permission to read, we might end up thinking LFI is not possible when we just lacked permissions on a specific file.

However, when we try to read `/etc/passwd` the server detects our hacking attempt.

<img src="/santas_wishlist_registry/hacking_attempt_detected.png" alt="Trying to read /etc/passwd" width="600">
_Trying to read /etc/passwd_

If we enter `naughtylist.txt` we see a **No such list** message.

<img src="/santas_wishlist_registry/no_such_list.png" alt="Trying to read arbitrary file" width="600">
_Trying to read arbitrary file_

Interestingly, if we enter just a single dot we get a directory listing showing wishlist.txt. This confirms to me that we need to bypass the input filtering to escape the directory and read a secret file.

<img src="/santas_wishlist_registry/single_dot.png" alt="Directory listing" width="600">
_Directory listing_

I tried different ways to encode my input and did research on filter evasion, but with no success. It seems that any input containing a slash or two dots in a row triggers the filter, and no way of obfuscating the input worked.

I was stuck here for a long time before I started realizing that the solution must have something to do with the emoji encoding we saw earlier. If our name is encoded into emojis, what if emojis are decoded back to characters? I went back to the front page to find out what emojis dots and slashes are translated into.

When I entered `../`, the output was two presents and a christmas tree.

<img src="/santas_wishlist_registry/dots_and_slashes_emoji.png" alt="Dots and slashes as name" width="600">
_Dots and slashes as name_

If we put these emojis in the `list` parameter on the wish page, we see a directory listing of the parent directory.

<img src="/santas_wishlist_registry/escaped_directory.png" alt="Directory listing of parent directory" width="600">
_Directory listing of parent directory_

Now we can enumerate the file system by replacing dots with presents and slashes with christmas trees. We find the flag in `../nice/flag.txt`.

<img src="/santas_wishlist_registry/flag.png" alt="Reading the flag" width="600">
_Reading the flag_

Flag: `O24{g!v3_7h3_3lve$_3moJI$_4Nd_ThEy_tRAv3rS3_TH3_w0r1D}`