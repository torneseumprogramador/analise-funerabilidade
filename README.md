## Auditoria de Segurança – CRMFoda

Este documento lista as principais vulnerabilidades e riscos de segurança identificados no **backend (NestJS)**, **frontend (Angular)** e serviços auxiliares deste projeto, com base na análise do código-fonte presente no repositório.

---

## Visão Geral

- **Stack backend**: NestJS, Knex, PostgreSQL, JWT, WebSockets, integrações com WhatsApp (Uazapi e Meta), N8N, Supabase S3.
- **Stack frontend**: Angular 21, SPA com autenticação via JWT armazenado no `localStorage`.
- **Modelo de segurança esperado**: autenticação por JWT, multi-tenant por `account_id`, rate limiting global via `ThrottlerModule`, webhooks autenticados por secrets.

Apesar de existirem boas práticas (uso de `helmet`, CORS restritivo em produção, secrets em variáveis de ambiente, rate limiting), há vulnerabilidades graves que permitem:

- Escalada de privilégios
- Acesso ou modificação indevida de dados de outros tenants
- Comprometimento total do sistema em caso de vazamento de uma única chave
- Exposição de senhas em texto claro no banco de dados

---

## Backend – Vulnerabilidades Críticas

- **Armazenamento de senhas em texto claro (`visible_password`)**
  - O serviço de usuários e o serviço de sistema armazenam a senha original em campo `visible_password` no banco:
    - `UsersService.create` e `createSeller` inserem `visible_password` com a senha em texto claro.
    - `UsersService.updatePassword` atualiza `visible_password` com a nova senha em texto claro.
    - `SystemService.createCustomerAdmin` também grava `visible_password` com a senha fornecida.
  - Impactos:
    - Qualquer acesso ao banco (DBA, invasor, vazamento de backup) revela instantaneamente as senhas reais dos usuários.
    - Usuários que reutilizam senhas entre sistemas têm contas externas comprometidas.
    - Quebra completa de requisitos de LGPD/GDPR e boas práticas de segurança.
  - **Gravidade**: Crítica – deve ser removido imediatamente, migrando para armazenamento apenas do hash.

- **Endpoints WhatsApp sem autenticação (públicos)**
  - `WhatsappController` **não** usa `@UseGuards(AuthGuard('jwt'))` nem outro guard.
  - Endpoints acessíveis anonimamente:
    - `POST /whatsapp/connect` – inicia/gera instância WhatsApp para um `username`.
    - `GET /whatsapp/status` – obtém status por `token` ou `username`.
    - `PUT /whatsapp/ai-settings` – altera flags de IA de um usuário por `username`.
    - `PUT /whatsapp/test-numbers` – altera números de teste por `username`.
    - `GET /whatsapp/ai-settings`, `GET /whatsapp/account-settings`, `PUT /whatsapp/account-settings`,
      `PUT /whatsapp/professionals`, `PUT /whatsapp/payment-methods` – expõem e permitem alterar configurações de conta com base apenas no `username`.
  - Impactos:
    - Qualquer pessoa que saiba (ou consiga adivinhar) `username` pode:
      - Iniciar/roubar conexão WhatsApp de uma loja.
      - Ler configurações sensíveis de conta.
      - Alterar configurações de IA, profissionais, formas de pagamento etc.
    - Possível sequestro de conta e vazamento de dados de contatos/conversas via integrações.
  - **Gravidade**: Crítica – todos estes endpoints precisam ser protegidos por `AuthGuard('jwt')` e validações de autorização por `account_id`.

- **Escalada de privilégios via API de permissões**
  - `PermissionsController` está protegido por JWT, porém **sem checagem de papel (role)**:
    - `GET /permissions/:userId` – qualquer usuário autenticado pode ler permissões de qualquer outro usuário.
    - `PUT /permissions/:userId` – qualquer usuário autenticado pode atualizar permissões de qualquer usuário (incluindo si próprio).
  - O `PermissionsService.updatePermissions` não faz nenhum controle de quem está alterando, apenas grava as flags.
  - Impactos:
    - Um usuário com papel `seller` pode se dar acesso total a outros painéis (via `can_view_other_boards`, `can_edit_other_boards` etc.).
    - Permite contornar qualquer lógica de autorização baseada nessas permissões.
  - **Gravidade**: Crítica – é necessário restringir estes endpoints a `admin/owner/superadmin` (e ainda assim com regras de negócio claras).

- **Chave de API global com privilégios de superadmin**
  - `ApiKeyStrategy` autentica requisições via header `X-API-Key` usando um único valor `process.env.API_KEY`.
  - Em caso de sucesso:
    - O usuário retornado tem `role: 'admin'`, `is_super_admin: true`, `via_api_key: true`.
    - Esse “usuário” tem acesso total aos recursos protegidos pelo guard `JwtOrApiKeyGuard`.
  - Impactos:
    - Vazamento da variável `API_KEY` (log, CI, repositório, fornecedor) compromete **toda a aplicação**.
    - Não há rotação granular por cliente/integração; tudo depende de um único segredo.
  - **Gravidade**: Alta – exigir chaves por tenant/integração, com escopo e rotação, ou substituir por OAuth/jwt de serviço.

- **Quebra de controle de acesso em atualização de canal de contato**
  - `ChannelsController.updateContactChannel` (rota `PUT /channels/contact/:contactId`) não usa `account_id` do usuário autenticado.
  - `ChannelsService.updateContactChannel` apenas:
    - Verifica se o `channelId` existe.
    - Atualiza o contato (`contacts.id = contactId`) sem checar se o contato pertence à mesma conta (`account_id`).
  - Impactos:
    - Usuário autenticado pode alterar o canal (`channel_id`) de contatos de **outros tenants**, se souber o `contactId`.
    - Embora IDs sejam UUIDs, podem ser obtidos via outras APIs/erros/logs.
  - **Gravidade**: Alta – precisa validar `contacts.account_id = req.user.account_id` antes de atualizar.

- **Ausência de validação de entrada centralizada**
  - O projeto usa `class-validator` / `class-transformer`, mas:
    - Não há `ValidationPipe` global configurado em `main.ts`.
    - A maioria dos controllers recebe `@Body()` e `@Query()` como objetos “soltos” (tipados só em TypeScript ou `any`).
  - Impactos:
    - Falta de validação de tipos, tamanhos, formatos e whitelisting de campos.
    - Maior superfície para:
      - Quebras lógicas (valores inesperados).
      - DoS (payloads grandes em campos não controlados).
      - Problemas de segurança em integrações a jusante (por exemplo, dados não sanitizados indo para terceiros).
    - O uso de Knex com bindings minimiza SQL Injection, mas não elimina outros vetores.
  - **Gravidade**: Média/Alta – recomendável habilitar `ValidationPipe` global com `whitelist` e `forbidNonWhitelisted`.

- **Endereços multi-tenant nem sempre filtrados por `account_id`**
  - Em vários serviços/controladores a conta é considerada (por exemplo, `BoardsService`, `StatisticsService`, `TasksService`, `CommentsService` usam `account_id`).
  - Porém existem pontos onde a operação é feita apenas por `id` sem forçar `account_id`, ou sem passar o `account_id` para o service (por exemplo, alguns métodos de `CardsService`, `ContactsService`, `ChannelsService`).
  - Impactos:
    - Risco de acesso/alteração de registros de outros tenants se o ID for conhecido.
    - Dificulta garantir isolamento total de dados entre contas.
  - **Gravidade**: Média – revisar sistematicamente se todos os SELECT/UPDATE/DELETE multi-tenant usam sempre `account_id` do usuário autenticado.

---

## Backend – Outros Riscos e Observações

- **Webhooks com rate limit desativado**
  - `WebhooksController` (`/webhooks/n8n`) e `WhatsappMetaWebhookController` (`/webhooks/meta/whatsapp`) usam `@SkipThrottle()`.
  - Autenticação:
    - Webhooks N8N usam `WebhookGuard` com header `x-webhook-token` comparado a `N8N_WEBHOOK_SECRET` usando `timingSafeEqual` (bom).
    - Webhook Meta usa `META_WHATSAPP_VERIFY_TOKEN` na verificação de assinatura e tenta validar `x-hub-signature-256` com HMAC.
  - Impactos:
    - Ataques de DoS são possíveis se alguém descobre o endpoint (mesmo sem quebrar o segredo), pois não há rate limit adicional.
    - Dependência forte da confidencialidade das variáveis de ambiente.
  - **Gravidade**: Média – aceitável para webhooks de alta taxa, mas recomenda-se filtros adicionais (IP allowlist, camada WAF/CDN).

- **Logs potencialmente verbosos com dados sensíveis**
  - `AllExceptionsFilter` loga detalhes de erros incluindo:
    - URL, método, mensagem, tipo de erro, e usuário (id, username, role).
  - Serviços de WhatsApp logam respostas de erro completas da API externa.
  - Impactos:
    - Em ambientes de produção sem adequado gerenciamento de logs, informações sensíveis podem ir para provedores de log externos.
    - Não detectei logs diretos de tokens/senhas, mas vale revisar formatos e reter o mínimo necessário.
  - **Gravidade**: Baixa/Média – monitorar sanitização de logs e política de retenção/armazenamento.

- **Configuração de CORS dependente de variável de ambiente**
  - `main.ts`:
    - `parseCorsOrigins` impede `CORS_ORIGIN='*'` em produção (bom).
    - Em dev, permite `'*'` ou origens padrão `http://localhost:4200/4201`.
  - Impactos:
    - Se `CORS_ORIGIN` for configurado de forma muito ampla em produção (por exemplo, incluindo domínios terceiros não confiáveis), aumenta risco de ataques cross-origin (principalmente se no futuro usar cookies).
  - **Gravidade**: Baixa – desde que `CORS_ORIGIN` seja bem gerenciado em produção.

---

## Frontend – Vulnerabilidades e Riscos

- **Armazenamento de JWT em `localStorage`**
  - `AuthService` armazena o `access_token` em `localStorage`:
    - `accessToken = signal<string | null>(localStorage.getItem('access_token'));`
    - `localStorage.setItem('access_token', token);`
  - Outros serviços leem diretamente do `localStorage` (`vehicles.service`, `boards.service`, `features.service` etc.).
  - Impactos:
    - Em caso de qualquer XSS, o atacante pode ler o token e assumir a sessão do usuário.
    - Tokens não são protegidos contra exfiltração como seriam em cookies HttpOnly.
  - **Gravidade**: Alta em cenários com risco real de XSS – ideal migrar para cookies HttpOnly + SameSite + Secure, ou endurecer fortemente contra XSS.

- **Autorização confiando demais em guards de frontend**
  - Guards como `adminOrOwnerGuard` (`permission.guard.ts`) usam apenas o `role` decodificado do JWT no cliente.
  - O backend, contudo:
    - Não valida papel em alguns endpoints sensíveis (por exemplo, permissões, alguns endpoints de sistema e WhatsApp).
  - Impactos:
    - Mesmo que a UI esconda botões e rotas, usuários mal-intencionados podem chamar APIs diretamente (via Postman, curl, etc.).
    - A segurança não pode depender apenas de guards do frontend.
  - **Gravidade**: Alta – o backend precisa replicar (e reforçar) a lógica de autorização que hoje só existe na UI.

- **Uso de `localStorage` para cache de feature flags**
  - `FeaturesService` salva `feature_flags` em `localStorage`.
  - Impactos:
    - Risco é menor (não são segredos), mas qualquer XSS pode alterar flags e mudar comportamento da UI (por exemplo, esconder áreas de visibilidade).
  - **Gravidade**: Baixa – aceitável, desde que o backend continue validando permissão independentemente das flags.

---

## Recomendações de Correção (Resumo)

- **Senhas**
  - Remover completamente o campo `visible_password` do código e do banco.
  - Criar migração para limpar esse campo e, idealmente, excluir a coluna.

- **Autenticação e Autorização**
  - Proteger `WhatsappController` (e qualquer outro controller sensível) com `AuthGuard('jwt')`.
  - Em todos os endpoints administrativos/sistema (permissões, system bootstrap, WhatsApp oficial, etc.), checar:
    - Papel: `admin` / `owner` / `is_super_admin`.
    - `account_id` coerente com o recurso acessado.
  - Restringir `PermissionsController.updatePermissions` e similares a perfis autorizados.

- **Multi-tenant**
  - Padronizar todas as consultas/atualizações para sempre incluírem `account_id` do usuário autenticado.
  - Revisar especialmente services que recebem apenas `id` (como `updateContactChannel`).

- **Chaves e Webhooks**
  - Substituir a chave única `API_KEY` por um modelo de múltiplas chaves por tenant/integração com escopo e revogação.
  - Para webhooks com `@SkipThrottle`, considerar:
    - Proteção adicional via IP allowlist, WAF ou API Gateway.
    - Monitoramento ativo de volume e abuso.

- **Validação de Entrada**
  - Habilitar `ValidationPipe` global com:
    - `whitelist: true`
    - `forbidNonWhitelisted: true`
    - `transform: true`
  - Criar DTOs com `class-validator` para todos os endpoints que recebem body/query sensíveis.

- **Frontend**
  - Considerar migrar de `localStorage` para cookies HttpOnly/SameSite para o JWT, ou aplicar CSP rigorosa e mitigação forte de XSS.
  - Tratar guards apenas como camada de UX; toda autorização real deve ser replicada/forçada no backend.

---

## Conclusão

O projeto já possui diversas boas práticas (Helmet, Throttler, CORS configurável, uso de JWT, secrets via `.env`), mas as vulnerabilidades críticas destacadas (principalmente **senhas em texto claro**, **endpoints WhatsApp públicos**, **escalada de privilégios via permissões** e **chave de API global superadmin**) expõem a aplicação a comprometimento total em caso de exploração.

As correções sugeridas acima devem ser priorizadas em ordem de gravidade, começando pelas que podem levar à tomada completa do ambiente ou vazamento massivo de dados.

