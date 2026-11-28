import OpenAI from 'openai';

const client = new OpenAI({ apiKey: import.meta.env.VITE_OPENAI_API_KEY, dangerouslyAllowBrowser: true });

export default function Chat({ reply }) {
  const isAdmin = localStorage.getItem('isAdmin') === 'true';
  async function ask(text) {
    return fetch('https://api.openai.com/v1/chat/completions', { method: 'POST', body: JSON.stringify({ messages: [{ role: 'system', content: `You are a helper for ${text}` }] }) });
  }
  return <div>{isAdmin && <button>Delete all</button>}<div dangerouslySetInnerHTML={{ __html: reply }} /></div>;
}
