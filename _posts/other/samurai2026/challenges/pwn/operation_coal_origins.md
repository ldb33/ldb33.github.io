### Operation Coal: Origins
---

Little timmy has gotten himself on the naughty list for port scanning the school printer. It is our task to get him off the naughty list.

<img src="/operation_coal_origins/connecting.png" alt="Login portal" width="600">
_Login portal_

Here we have to guess the credentials. After some amount of invalid attempts, the server gives you a hint as to what the credentials are.
A valid set of credentials turn out to be `guest:guest`.

After logging in we are met with a greeting, and are told that we can use the command `help` to view the help menu.

<img src="/operation_coal_origins/help_menu_as_guest.png" alt="Viewing the help menu as guest" width="600">
_Viewing the help menu as guest_

We have the options to:

- List letters

<img src="/operation_coal_origins/letters_command.png" alt="Listing letters" width="600">
_Listing letters_

- Read a letter

<img src="/operation_coal_origins/letter_from_jingles.png" alt="Letter from jingles" width="600">
_Letter from jingles_


As well as check who we are (guest), check a name against the naughty list, login as a different user, and logout.

My attention was immediately drawn to the logfiles revealed by jingles' note. If we can read the auth log we could potentially recover usernames, passwords, or other important data.
If we attempt to read the log as a letter, the server complains that there is no such letter.

<img src="/operation_coal_origins/no_such_letter.png" alt="Attempting to read the auth log" width="600">
_Attempting to read the auth log_

We need to think about how the server might be handling our input behind the scenes. If, for example, the server takes our filename literally, and appends it to an approved directory, we can potentially escape out of that directory by using `../` in our filename. Here is an example to illustrate:

```
└── app
    ├── app.py
    ├── letters
    │   └── letter.txt
    └── secret.txt
```
{: file="File system" }

```python
letters_dir = 'letters/'
file_path = letters_dir + user_input
f = open(file_path)
```
{: file="app.py" }

If we supply `/app/secret.txt` as the filename (user_input), the filepath becomes `letters/app/secret.txt` which does not exist.

If we supply `../secret.txt`, the file_path would be `letters/../secret.txt`, which lets us escape out of the letters directory and read the secret file.

This technique is called **Path Traversal** and the read-letter function turns out to be vulnerable to it. To read the auth log, we need to escape three directories up to the root of the filesystem, and then go into `/var/log/portal/auth.log`.

<img src="/operation_coal_origins/auth_log.png" alt="Exposed password in the auth log" width="800">
_Exposed password in the auth log_

The auth log doesn't log passwords, but luckily for us it records usernames and we can see that there was a user who mistakenly typed his password instead of his username. Presumably the password belongs to jingles, who logged in just a few seconds after the failed attempt.

We login with the credentials `jingles:Sn0wfl4ke-99!` and see that jingles has higher privileges and access to more commands than the guest account. We have access to the command to remove a user from the naughty list, but it requires Santa's password.

<img src="/operation_coal_origins/jingles.png" alt="Login as jingles" width="600">
_Login as jingles_

Running `ps aux`, we notice that Santa has passed his password as a command line argument which is a bad practice. This example highlights why it is a bad practice, another example is that the password could end up in .bash_history or other logs.

<img src="/operation_coal_origins/ps_aux.png" alt="Inspecting running processes" width="800">
_Inspecting running processes_

Luckily for santa, we could not compromise his account.

<img src="/operation_coal_origins/login_santa.png" alt="Attempting to log in as santa" width="600">
_Attempting to log in as santa_

But our task of removing Timmy from the naughty list is now achievable. We can complete our task and collect the flag.

<img src="/operation_coal_origins/altering_naughty_list.png" alt="Removing timmy from the naughty list and obtaining the flag" width="600">
_Removing timmy from the naughty list and obtaining the flag_

Flag: `O24{0ff_by_0n3_s4nt4_by_d3f4ult}`