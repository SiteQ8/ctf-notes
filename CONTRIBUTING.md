# Contributing

To add or correct a command, edit `docs/commands.js` and send a pull request. Each command is one line under its subject:

```js
['blue', 'Listening ports and their programs', 'ss -tulpn'],
```

The first word is the team (`blue`, `red` or `purple`), then what the command does in a few plain words, then the command. Try it before you send it, and use names such as `domain.com`, `IP` and `PORT` where the reader fills in their own.

For the page itself, open `docs/index.html` in a browser. There is nothing to build.

If you only want to report a mistake, open an issue. For a security problem, see [SECURITY.md](SECURITY.md).
