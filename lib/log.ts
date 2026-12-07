export type Log = (category: string, message: string) => void;

function timestamp(): string {
    const d = new Date();
    return `${d.toTimeString().slice(0, 8)}.${String(d.getMilliseconds()).padStart(3, '0')}`;
}

// Кожен рядок лога: час, ім'я вузла, категорія події
export function createLogger(name: string): Log {
    return (category, message) => {
        console.log(`${timestamp()} [${name}] ${category.padEnd(5)} ${message}`);
    };
}
