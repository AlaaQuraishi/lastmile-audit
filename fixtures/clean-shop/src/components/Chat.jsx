import { useState } from 'react';

export default function Chat({ token }) {
  const [reply, setReply] = useState('');
  async function ask(text) {
    const r = await fetch('/api/chat', { method: 'POST', headers: { Authorization: `Bearer ${token}`, 'Content-Type': 'application/json' }, body: JSON.stringify({ text }) });
    setReply((await r.json()).reply);
  }
  return <div><p>{reply}</p><button onClick={() => ask('hi')}>Ask</button></div>;
}
export function clear(el) { el.innerHTML = ''; }
