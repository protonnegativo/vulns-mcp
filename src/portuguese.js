// Queries typed in Portuguese. The archive is in English, so the security words people use in
// Portuguese are turned into the English ones before the search: "burlar autenticação jwt" becomes
// "bypass authentication jwt". Keys have no accents (the query is folded first). Only words that
// are not also common English or product names are here, so English queries pass untouched.

const EXPRESSIONS = {
  'tomada de conta': 'account takeover',
  'roubo de conta': 'account takeover',
  'sequestro de conta': 'account takeover',
  'tomada de subdominio': 'subdomain takeover',
  'sequestro de subdominio': 'subdomain takeover',
  'sequestro de sessao': 'session hijacking',
  'fixacao de sessao': 'session fixation',
  'execucao remota de codigo': 'remote code execution',
  'execucao de codigo': 'code execution',
  'execucao de comandos': 'command execution',
  'execucao de comando': 'command execution',
  'injecao de comandos': 'command injection',
  'injecao de comando': 'command injection',
  'injecao de codigo': 'code injection',
  'injecao de sql': 'sql injection',
  'injecao sql': 'sql injection',
  'injecao de html': 'html injection',
  'injecao de template': 'template injection',
  'injecao de prompt': 'prompt injection',
  'injecao de cabecalho': 'header injection',
  'escalacao de privilegios': 'privilege escalation',
  'escalacao de privilegio': 'privilege escalation',
  'elevacao de privilegios': 'privilege escalation',
  'elevacao de privilegio': 'privilege escalation',
  'condicao de corrida': 'race condition',
  'controle de acesso': 'access control',
  'redirecionamento aberto': 'open redirect',
  'travessia de diretorios': 'path traversal',
  'travessia de diretorio': 'path traversal',
  'leitura de arquivos': 'file read',
  'leitura de arquivo': 'file read',
  'inclusao de arquivo': 'file inclusion',
  'envio de arquivos': 'file upload',
  'envio de arquivo': 'file upload',
  'upload de arquivos': 'file upload',
  'upload de arquivo': 'file upload',
  'redefinicao de senha': 'password reset',
  'recuperacao de senha': 'password reset',
  'troca de senha': 'password change',
  'reset de senha': 'password reset',
  'negacao de servico': 'denial of service',
  'estouro de buffer': 'buffer overflow',
  'estouro de memoria': 'buffer overflow',
  'corrupcao de memoria': 'memory corruption',
  'vazamento de dados': 'information disclosure',
  'vazamento de informacoes': 'information disclosure',
  'exposicao de dados': 'information disclosure',
  'dados pessoais': 'personal data',
  'dados sensiveis': 'sensitive data',
  'forca bruta': 'brute force',
  'limite de taxa': 'rate limit',
  'limite de requisicoes': 'rate limit',
  'verificacao em duas etapas': '2fa',
  'autenticacao de dois fatores': '2fa',
  'dois fatores': '2fa',
  'duas etapas': '2fa',
  'logica de negocio': 'business logic',
  'envenenamento de cache': 'cache poisoning',
  'contrabando de requisicoes': 'request smuggling',
  'poluicao de prototipo': 'prototype pollution',
  'desserializacao insegura': 'insecure deserialization',
  'chave de api': 'api key',
  'chaves de api': 'api key',
  'codigo fonte': 'source code',
  'link quebrado': 'broken link',
  'nota fiscal': 'invoice',
};

const WORDS = {
  burlar: 'bypass', burlando: 'bypass', contornar: 'bypass', contornando: 'bypass', driblar: 'bypass',
  autenticacao: 'authentication', autorizacao: 'authorization', permissao: 'permission', permissoes: 'permission',
  injecao: 'injection', senha: 'password', senhas: 'password', conta: 'account', contas: 'account',
  usuario: 'user', usuarios: 'user', sessao: 'session', cabecalho: 'header', cabecalhos: 'header',
  requisicao: 'request', requisicoes: 'request', resposta: 'response', respostas: 'response',
  arquivo: 'file', arquivos: 'file', diretorio: 'directory', diretorios: 'directory',
  redirecionamento: 'redirect', desserializacao: 'deserialization', falsificacao: 'forgery',
  vazamento: 'leak', vazamentos: 'leak', exposicao: 'exposure', exposto: 'exposed', exposta: 'exposed',
  armazenado: 'stored', refletido: 'reflected', cego: 'blind', cega: 'blind',
  pagamento: 'payment', pagamentos: 'payment', preco: 'price', carrinho: 'cart', cupom: 'coupon', desconto: 'discount', reembolso: 'refund',
  convite: 'invite', convites: 'invite', mensagem: 'message', mensagens: 'message', imagem: 'image', imagens: 'image',
  chave: 'key', chaves: 'key', segredo: 'secret', segredos: 'secret', credenciais: 'credential', nuvem: 'cloud',
  subdominio: 'subdomain', subdominios: 'subdomain', dominio: 'domain', dominios: 'domain',
  criptografia: 'cryptography', assinatura: 'signature', certificado: 'certificate', navegador: 'browser', extensao: 'extension',
  manipulacao: 'manipulation', verificacao: 'verification', validacao: 'validation', filtro: 'filter', filtros: 'filter',
  aplicativo: 'app', servidor: 'server', memoria: 'memory', privilegio: 'privilege', privilegios: 'privilege', escalacao: 'escalation',
  banco: 'bank', telefone: 'phone', cartao: 'card', perfil: 'profile', comentario: 'comment', comentarios: 'comment', compartilhamento: 'sharing',
  alterar: 'change', apagar: 'delete', excluir: 'delete', deletar: 'delete', roubar: 'steal', roubo: 'theft', acessar: 'access', acesso: 'access',
  inteligencia: 'ai', privado: 'private', privada: 'private', privados: 'private', interno: 'internal', interna: 'internal',
};

// Left out of a query that has Portuguese words in it: they say nothing about the bug.
const FILLER = new Set(`de da do das dos em no na nos nas um uma uns umas com sem para pra por pelo pela via ao aos que se ou
como onde quando qual quais sobre entre mais outro outra outros outras seu sua meu minha
falha falhas vulnerabilidade vulnerabilidades bug bugs explorar explorando exploracao achar encontrar relatos reports report exemplos exemplo`.split(/\s+/));

const EXPRESSION = new RegExp(`\\b(?:${Object.keys(EXPRESSIONS).sort((a, b) => b.length - a.length).join('|')})\\b`, 'g');

// `query` already lower case and without accents. Quoted phrases are left as typed.
export function translate(query) {
  let hit = false;
  const parts = query.split(/("[^"]*")/).map((part, i) => {
    if (i % 2) return part;
    return part
      .replace(EXPRESSION, (m) => { hit = true; return EXPRESSIONS[m]; })
      .replace(/[a-z0-9]+/g, (w) => { if (!Object.hasOwn(WORDS, w)) return w; hit = true; return WORDS[w]; });
  });
  if (!hit) return query;
  return parts.map((part, i) => (i % 2 ? part : part.replace(/(?<![\w.-])[a-z]+(?![\w-])/g, (w) => (FILLER.has(w) ? ' ' : w)))).join('').replace(/\s+/g, ' ').trim();
}
