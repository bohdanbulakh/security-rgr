// Команди зі stdin для клієнта, сервера і маршрутизатора
import readline from 'node:readline';
import type { Log } from './log.js';

export type Commands = Record<string, (...args: string[]) => unknown>;

export function runCommands(commands: Commands, log: Log): void {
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
            .catch((e: Error) => log('cli', `${name} failed: ${e.message}`));
    });
}
