# Privacy policy

gtasks-mcp is a self-hosted Google Tasks server and command-line tool. Each copy is run by the person who
installs it, for their own Google accounts. This policy covers the hosted copy run by nijalabs and any copy
built from this repository.

## What it accesses

- **Google sign-in (OpenID, email):** used only to check who is calling the server, so that only allowed
  people can use it.
- **Google Tasks:** the task lists and tasks of the Google accounts the operator signs in, read and changed
  only when a caller asks the server to.

## What it stores

- Google sign-in credentials (OAuth tokens) for the accounts the operator signed in, on the operator's own
  machine, readable only by the operator's user account.
- An audit line for each tool call: who called, which tool, which account and whether it worked. Never
  task titles, notes or other task content.

## What it does not do

- It does not sell, share or send your data to anyone other than Google's own APIs.
- It does not use your data for advertising, analytics or training.
- It keeps no copy of your tasks: they stay in Google Tasks.

## Removing access

Sign out with `gtasks auth logout`, or remove the app's access at
https://myaccount.google.com/permissions. Both stop all further access.

## Contact

info@nijalabs.com
