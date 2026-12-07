// Команди зі stdin для клієнта і сервера
const readline = require('readline');

function runCommands(commands, log) {
    readline.createInterface({ input: process.stdin, terminal: false }).on('line', (line) => {
        const [name, ...args] = line.trim().split(/\s+/);
        if (!name) return;
        const command = commands[name];
        if (!command) {
            log('cli', `unknown command "${name}", type "help"`);
            return;
        }
        Promise.resolve()
            .then(() => command(...args))
            .catch((e) => log('cli', `${name} failed: ${e.message}`));
    });
}

module.exports = { runCommands };
