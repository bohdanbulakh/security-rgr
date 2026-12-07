// Формати повідомлень: пакети мережі маршрутизаторів і повідомлення TLS усередині них

// Роль кінцевого вузла: клієнт або сервер
export enum Role {
    CLIENT = 'client',
    SERVER = 'server',
}

// ---------- мережа ----------

export enum PacketType {
    // Між сусідніми маршрутизаторами
    LINK_HELLO = 'link-hello',
    LINK_DOWN = 'link-down',
    LSA = 'lsa',
    // Між кінцевим вузлом і його маршрутизатором
    HOST_HELLO = 'host-hello',
    HOST_ACCEPT = 'host-accept',
    HOST_REJECT = 'host-reject',
    UNREACHABLE = 'unreachable',
    // Дані: одноадресний TLS і бродкаст
    TLS = 'tls',
    BCAST = 'bcast',
}

export interface LinkHelloPacket {
    type: PacketType.LINK_HELLO;
    id: string;
}

export interface LinkDownPacket {
    type: PacketType.LINK_DOWN;
}

// Оголошення стану каналів: живі сусіди маршрутизатора і підключені до нього кінцеві вузли
export interface LsaPacket {
    type: PacketType.LSA;
    origin: string;
    seq: number;
    neighbors: string[];
    hosts: string[];
}

export interface HostHelloPacket {
    type: PacketType.HOST_HELLO;
    id: string;
    role: Role;
}

export interface HostAcceptPacket {
    type: PacketType.HOST_ACCEPT;
    router: string;
}

export interface HostRejectPacket {
    type: PacketType.HOST_REJECT;
    reason: string;
}

export interface UnreachablePacket {
    type: PacketType.UNREACHABLE;
    dst: string;
}

// Пакет, який кінцевий вузол віддає своєму маршрутизатору: адресу відправника
// підставляє маршрутизатор, тож підробити її не можна
export interface HostTlsPacket {
    type: PacketType.TLS;
    dst: string;
    body: TlsMessage;
}

export interface TlsPacket extends HostTlsPacket {
    src: string;
    ttl: number;
    hops: number;
}

export interface BroadcastBody {
    text: string;
    ts: number;
    signature: string;
}

export interface HostBroadcastPacket {
    type: PacketType.BCAST;
    bid: string;
    body: BroadcastBody;
}

export interface BroadcastPacket extends HostBroadcastPacket {
    src: string;
    // Маршрутизатор відправника - корінь дерева, по якому йде бродкаст
    origin: string;
    hops: number;
}

export type Packet =
    | LinkHelloPacket
    | LinkDownPacket
    | LsaPacket
    | HostHelloPacket
    | HostAcceptPacket
    | HostRejectPacket
    | UnreachablePacket
    | HostTlsPacket
    | TlsPacket
    | HostBroadcastPacket
    | BroadcastPacket;

// ---------- TLS ----------

export enum MessageType {
    CLIENT_HELLO = 'client_hello',
    SERVER_HELLO = 'server_hello',
    KEY_EXCHANGE = 'key_exchange',
    RECORD = 'record',
    ALERT = 'alert',
}

export enum RecordKind {
    FINISHED = 'finished',
    CHAT = 'chat',
    FILE = 'file',
}

export interface ClientHello {
    t: MessageType.CLIENT_HELLO;
    sid: string;
    version: string;
    random: string;
    suites: string[];
}

export interface ServerHello {
    t: MessageType.SERVER_HELLO;
    sid: string;
    random: string;
    suite: string;
    certificate: string;
}

export interface KeyExchange {
    t: MessageType.KEY_EXCHANGE;
    sid: string;
    premaster: string;
}

// Зашифрований запис: sid, номер і тип відкриті, але захищені тегом GCM (AAD)
export interface TlsRecord {
    t: MessageType.RECORD;
    sid: string;
    seq: number;
    kind: RecordKind;
    ct: string;
    tag: string;
}

export interface Alert {
    t: MessageType.ALERT;
    sid: string;
    reason: string;
}

export type TlsMessage = ClientHello | ServerHello | KeyExchange | TlsRecord | Alert;

// Вміст записів після розшифрування
export interface FinishedPayload {
    message: string;
    verify: string;
}

export interface ChatPayload {
    text: string;
}

export interface FilePayload {
    name: string;
    size: number;
    sha256: string;
    index: number;
    total: number;
    data: string;
}
