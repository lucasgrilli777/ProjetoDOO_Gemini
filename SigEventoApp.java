import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.LocalDate;
import java.time.LocalDateTime;
import java.time.Period;
import java.time.format.DateTimeFormatter;
import java.time.format.DateTimeParseException;
import java.util.*;
import java.util.stream.Collectors;

/**
 * SigEvento - Sistema de Gerenciamento de Eventos (Modo Terminal - Arquivo Unico)
 * Implementacao completa em Java cobrindo os perfis (Gerente, Organizador, Participante),
 * requisitos funcionais (RF001 a RF039.1), requisitos nao-funcionais (seguranca com hash SHA-256,
 * controle de acesso RBAC, conformidade/mascaramento de dados) e entidades do modelo ER.
 */
public class SigEventoApp {

    // =========================================================================
    // ENUMS DE DOMINIO
    // =========================================================================

    enum PerfilUsuario {
        GERENTE("Gerente da Plataforma"),
        ORGANIZADOR("Organizador de Eventos"),
        PARTICIPANTE("Participante");

        private final String descricao;

        PerfilUsuario(String descricao) {
            this.descricao = descricao;
        }

        public String getDescricao() {
            return descricao;
        }
    }

    enum TipoEvento {
        PUBLICO, PRIVADO
    }

    enum StatusAprovacao {
        PENDENTE_APROVACAO, APROVADO, REJEITADO, EXCLUSAO_PENDENTE, EXCLUIDO
    }

    enum StatusContestacao {
        PENDENTE, DEFERIDA, INDEFERIDA
    }

    enum TipoQuestao {
        ABERTA, MULTIPLA_ESCOLHA, ESCALA
    }

    // =========================================================================
    // UTILITARIOS DE SEGURANCA E FORMATACAO (RNF01, RNF04)
    // =========================================================================

    static class SegurancaUtil {
        public static String hashSenha(String senha) {
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                byte[] hash = digest.digest(senha.getBytes(StandardCharsets.UTF_8));
                StringBuilder hex = new StringBuilder();
                for (byte b : hash) {
                    hex.append(String.format("%02x", b));
                }
                return hex.toString();
            } catch (NoSuchAlgorithmException e) {
                throw new RuntimeException("Erro ao aplicar hash na senha", e);
            }
        }

        public static String mascararCpf(String cpf) {
            if (cpf == null || cpf.length() < 4) return "***";
            String limpo = cpf.replaceAll("[^0-9]", "");
            if (limpo.length() == 11) {
                return "***." + limpo.substring(3, 6) + ".***-" + limpo.substring(9);
            }
            return "***" + cpf.substring(cpf.length() - 3);
        }
    }

    // =========================================================================
    // ENTIDADES DO MODELO DE DOMINIO (ALINHADAS AO ER E RFs)
    // =========================================================================

    static class Usuario {
        private final int id;
        private String cpf;
        private String rg;
        private String nome;
        private String genero;
        private LocalDate dataNascimento;
        private String email;
        private String telefone;
        private String senhaHash;
        private PerfilUsuario perfil;
        private boolean ativo;

        public Usuario(int id, String cpf, String rg, String nome, String genero,
                       LocalDate dataNascimento, String email, String telefone,
                       String senhaPlana, PerfilUsuario perfil) {
            this.id = id;
            this.cpf = cpf;
            this.rg = rg;
            this.nome = nome;
            this.genero = genero;
            this.dataNascimento = dataNascimento;
            this.email = email.toLowerCase().trim();
            this.telefone = telefone;
            this.senhaHash = SegurancaUtil.hashSenha(senhaPlana);
            this.perfil = perfil;
            this.ativo = true;
        }

        public int getIdade() {
            if (dataNascimento == null) return 0;
            return Period.between(dataNascimento, LocalDate.now()).getYears();
        }

        public boolean autenticar(String senhaPlana) {
            return ativo && this.senhaHash.equals(SegurancaUtil.hashSenha(senhaPlana));
        }

        public int getId() { return id; }
        public String getCpf() { return cpf; }
        public void setCpf(String cpf) { this.cpf = cpf; }
        public String getRg() { return rg; }
        public void setRg(String rg) { this.rg = rg; }
        public String getNome() { return nome; }
        public void setNome(String nome) { this.nome = nome; }
        public String getGenero() { return genero; }
        public void setGenero(String genero) { this.genero = genero; }
        public LocalDate getDataNascimento() { return dataNascimento; }
        public void setDataNascimento(LocalDate dataNascimento) { this.dataNascimento = dataNascimento; }
        public String getEmail() { return email; }
        public void setEmail(String email) { this.email = email.toLowerCase().trim(); }
        public String getTelefone() { return telefone; }
        public void setTelefone(String telefone) { this.telefone = telefone; }
        public void setSenhaPlana(String senhaPlana) { this.senhaHash = SegurancaUtil.hashSenha(senhaPlana); }
        public PerfilUsuario getPerfil() { return perfil; }
        public void setPerfil(PerfilUsuario perfil) { this.perfil = perfil; }
        public boolean isAtivo() { return ativo; }
        public void setAtivo(boolean ativo) { this.ativo = ativo; }

        public String resumoSeguro() {
            return String.format("[ID:%d] %s | Perfil: %s | Email: %s | CPF: %s | Idade: %d | Genero: %s",
                    id, nome, perfil.getDescricao(), email, SegurancaUtil.mascararCpf(cpf), getIdade(), genero);
        }

        public String detalhesCompletos() {
            return String.format("ID: %d | Nome: %s | Perfil: %s | Email: %s | Tel: %s | CPF: %s | RG: %s | Nasc: %s (%d anos) | Genero: %s",
                    id, nome, perfil.getDescricao(), email, telefone, cpf, rg, dataNascimento, getIdade(), genero);
        }
    }

    static class LocalEvento {
        private final int id;
        private String nomeLocal;
        private String nomeRua;
        private String numero;
        private String cidade;
        private String estado;
        private String cep;
        private String referencia;

        public LocalEvento(int id, String nomeLocal, String nomeRua, String numero,
                           String cidade, String estado, String cep, String referencia) {
            this.id = id;
            this.nomeLocal = nomeLocal;
            this.nomeRua = nomeRua;
            this.numero = numero;
            this.cidade = cidade;
            this.estado = estado;
            this.cep = cep;
            this.referencia = referencia;
        }

        public int getId() { return id; }
        public String getNomeLocal() { return nomeLocal; }
        public void setNomeLocal(String nomeLocal) { this.nomeLocal = nomeLocal; }
        public String getNomeRua() { return nomeRua; }
        public void setNomeRua(String nomeRua) { this.nomeRua = nomeRua; }
        public String getNumero() { return numero; }
        public void setNumero(String numero) { this.numero = numero; }
        public String getCidade() { return cidade; }
        public void setCidade(String cidade) { this.cidade = cidade; }
        public String getEstado() { return estado; }
        public void setEstado(String estado) { this.estado = estado; }
        public String getCep() { return cep; }
        public void setCep(String cep) { this.cep = cep; }
        public String getReferencia() { return referencia; }
        public void setReferencia(String referencia) { this.referencia = referencia; }

        @Override
        public String toString() {
            return String.format("[Local #%d] %s - %s, %s, %s/%s (CEP: %s | Ref: %s)",
                    id, nomeLocal, nomeRua, numero, cidade, estado, cep, referencia);
        }
    }

    static class SalaTematica {
        private final int id;
        private final int idEvento;
        private String nome;
        private LocalDateTime dataInicio;
        private LocalDateTime dataFim;
        private int quantidadeMin;
        private int quantidadeMax;
        private int idLocal;
        private String enderecosEletronicos;
        private String urlImagem;
        private String urlLogo;
        private String palestrante;
        private final List<String> artigos = new ArrayList<>();
        private StatusAprovacao status = StatusAprovacao.APROVADO;
        private String motivoExclusao;

        public SalaTematica(int id, int idEvento, String nome, LocalDateTime dataInicio, LocalDateTime dataFim,
                            int quantidadeMin, int quantidadeMax, int idLocal, String enderecosEletronicos,
                            String urlImagem, String urlLogo, String palestrante, List<String> artigos) {
            this.id = id;
            this.idEvento = idEvento;
            this.nome = nome;
            this.dataInicio = dataInicio;
            this.dataFim = dataFim;
            this.quantidadeMin = quantidadeMin;
            this.quantidadeMax = quantidadeMax;
            this.idLocal = idLocal;
            this.enderecosEletronicos = enderecosEletronicos;
            this.urlImagem = urlImagem;
            this.urlLogo = urlLogo;
            this.palestrante = palestrante;
            if (artigos != null) this.artigos.addAll(artigos);
        }

        public int getId() { return id; }
        public int getIdEvento() { return idEvento; }
        public String getNome() { return nome; }
        public void setNome(String nome) { this.nome = nome; }
        public LocalDateTime getDataInicio() { return dataInicio; }
        public void setDataInicio(LocalDateTime dataInicio) { this.dataInicio = dataInicio; }
        public LocalDateTime getDataFim() { return dataFim; }
        public void setDataFim(LocalDateTime dataFim) { this.dataFim = dataFim; }
        public int getQuantidadeMin() { return quantidadeMin; }
        public void setQuantidadeMin(int quantidadeMin) { this.quantidadeMin = quantidadeMin; }
        public int getQuantidadeMax() { return quantidadeMax; }
        public void setQuantidadeMax(int quantidadeMax) { this.quantidadeMax = quantidadeMax; }
        public int getIdLocal() { return idLocal; }
        public void setIdLocal(int idLocal) { this.idLocal = idLocal; }
        public String getEnderecosEletronicos() { return enderecosEletronicos; }
        public void setEnderecosEletronicos(String enderecosEletronicos) { this.enderecosEletronicos = enderecosEletronicos; }
        public String getUrlImagem() { return urlImagem; }
        public void setUrlImagem(String urlImagem) { this.urlImagem = urlImagem; }
        public String getUrlLogo() { return urlLogo; }
        public void setUrlLogo(String urlLogo) { this.urlLogo = urlLogo; }
        public String getPalestrante() { return palestrante; }
        public void setPalestrante(String palestrante) { this.palestrante = palestrante; }
        public List<String> getArtigos() { return artigos; }
        public StatusAprovacao getStatus() { return status; }
        public void setStatus(StatusAprovacao status) { this.status = status; }
        public String getMotivoExclusao() { return motivoExclusao; }
        public void setMotivoExclusao(String motivoExclusao) { this.motivoExclusao = motivoExclusao; }

        @Override
        public String toString() {
            return String.format("[Sala #%d] %s | Palestrante: %s | Inicio: %s | Vagas: %d-%d | Artigos: %s | Status: %s",
                    id, nome, palestrante, dataInicio, quantidadeMin, quantidadeMax, artigos, status);
        }
    }

    static class Evento {
        private final int id;
        private final int idOrganizador;
        private String nome;
        private String descricao;
        private LocalDateTime dataInicio;
        private LocalDateTime dataFim;
        private int quantidadeMin;
        private int quantidadeMax;
        private int quantidadeHoras;
        private int idLocal;
        private String enderecosEletronicos;
        private String imagensEvento;
        private String logo;
        private TipoEvento tipo;
        private StatusAprovacao status;
        private int minimoPresencasSalasParaEventoPrincipal = 0;
        private String motivoExclusao;
        private final Set<String> emailsConvidados = new HashSet<>();

        public Evento(int id, int idOrganizador, String nome, String descricao,
                      LocalDateTime dataInicio, LocalDateTime dataFim,
                      int quantidadeMin, int quantidadeMax, int quantidadeHoras,
                      int idLocal, String enderecosEletronicos, String imagensEvento,
                      String logo, TipoEvento tipo, StatusAprovacao status) {
            this.id = id;
            this.idOrganizador = idOrganizador;
            this.nome = nome;
            this.descricao = descricao;
            this.dataInicio = dataInicio;
            this.dataFim = dataFim;
            this.quantidadeMin = quantidadeMin;
            this.quantidadeMax = quantidadeMax;
            this.quantidadeHoras = quantidadeHoras;
            this.idLocal = idLocal;
            this.enderecosEletronicos = enderecosEletronicos;
            this.imagensEvento = imagensEvento;
            this.logo = logo;
            this.tipo = tipo;
            this.status = status;
        }

        public int getId() { return id; }
        public int getIdOrganizador() { return idOrganizador; }
        public String getNome() { return nome; }
        public void setNome(String nome) { this.nome = nome; }
        public String getDescricao() { return descricao; }
        public void setDescricao(String descricao) { this.descricao = descricao; }
        public LocalDateTime getDataInicio() { return dataInicio; }
        public void setDataInicio(LocalDateTime dataInicio) { this.dataInicio = dataInicio; }
        public LocalDateTime getDataFim() { return dataFim; }
        public void setDataFim(LocalDateTime dataFim) { this.dataFim = dataFim; }
        public int getQuantidadeMin() { return quantidadeMin; }
        public void setQuantidadeMin(int quantidadeMin) { this.quantidadeMin = quantidadeMin; }
        public int getQuantidadeMax() { return quantidadeMax; }
        public void setQuantidadeMax(int quantidadeMax) { this.quantidadeMax = quantidadeMax; }
        public int getQuantidadeHoras() { return quantidadeHoras; }
        public void setQuantidadeHoras(int quantidadeHoras) { this.quantidadeHoras = quantidadeHoras; }
        public int getIdLocal() { return idLocal; }
        public void setIdLocal(int idLocal) { this.idLocal = idLocal; }
        public String getEnderecosEletronicos() { return enderecosEletronicos; }
        public void setEnderecosEletronicos(String enderecosEletronicos) { this.enderecosEletronicos = enderecosEletronicos; }
        public String getImagensEvento() { return imagensEvento; }
        public void setImagensEvento(String imagensEvento) { this.imagensEvento = imagensEvento; }
        public String getLogo() { return logo; }
        public void setLogo(String logo) { this.logo = logo; }
        public TipoEvento getTipo() { return tipo; }
        public void setTipo(TipoEvento tipo) { this.tipo = tipo; }
        public StatusAprovacao getStatus() { return status; }
        public void setStatus(StatusAprovacao status) { this.status = status; }
        public int getMinimoPresencasSalasParaEventoPrincipal() { return minimoPresencasSalasParaEventoPrincipal; }
        public void setMinimoPresencasSalasParaEventoPrincipal(int min) { this.minimoPresencasSalasParaEventoPrincipal = min; }
        public String getMotivoExclusao() { return motivoExclusao; }
        public void setMotivoExclusao(String motivoExclusao) { this.motivoExclusao = motivoExclusao; }
        public Set<String> getEmailsConvidados() { return emailsConvidados; }

        @Override
        public String toString() {
            return String.format("[Evento #%d] %s (%s) | Status: %s | Inicio: %s | Fim: %s | Carga: %dh | Vagas: %d-%d | Local ID: %d",
                    id, nome, tipo, status, dataInicio, dataFim, quantidadeHoras, quantidadeMin, quantidadeMax, idLocal);
        }
    }

    static class InscricaoEvento {
        private final int id;
        private final int idUsuario;
        private final int idEvento;
        private boolean presencaConfirmada;
        private String tipoParticipacao;
        private final LocalDateTime dataInscricao;
        private LocalDateTime dataPresenca;
        private boolean ativa;

        public InscricaoEvento(int id, int idUsuario, int idEvento, String tipoParticipacao) {
            this.id = id;
            this.idUsuario = idUsuario;
            this.idEvento = idEvento;
            this.tipoParticipacao = tipoParticipacao;
            this.dataInscricao = LocalDateTime.now();
            this.presencaConfirmada = false;
            this.ativa = true;
        }

        public int getId() { return id; }
        public int getIdUsuario() { return idUsuario; }
        public int getIdEvento() { return idEvento; }
        public boolean isPresencaConfirmada() { return presencaConfirmada; }
        public void marcarPresenca() {
            this.presencaConfirmada = true;
            this.dataPresenca = LocalDateTime.now();
        }
        public String getTipoParticipacao() { return tipoParticipacao; }
        public void setTipoParticipacao(String tipoParticipacao) { this.tipoParticipacao = tipoParticipacao; }
        public LocalDateTime getDataInscricao() { return dataInscricao; }
        public LocalDateTime getDataPresenca() { return dataPresenca; }
        public boolean isAtiva() { return ativa; }
        public void cancelar() { this.ativa = false; }
    }

    static class InscricaoSala {
        private final int id;
        private final int idUsuario;
        private final int idSala;
        private boolean presencaConfirmada;
        private LocalDateTime dataPresenca;

        public InscricaoSala(int id, int idUsuario, int idSala) {
            this.id = id;
            this.idUsuario = idUsuario;
            this.idSala = idSala;
            this.presencaConfirmada = false;
        }

        public int getId() { return id; }
        public int getIdUsuario() { return idUsuario; }
        public int getIdSala() { return idSala; }
        public boolean isPresencaConfirmada() { return presencaConfirmada; }
        public void marcarPresenca() {
            this.presencaConfirmada = true;
            this.dataPresenca = LocalDateTime.now();
        }
        public LocalDateTime getDataPresenca() { return dataPresenca; }
    }

    static class ContestacaoPresenca {
        private final int id;
        private final int idUsuario;
        private final int idEvento;
        private final Integer idSala;
        private final String textoJustificativa;
        private final String caminhoImagemProva;
        private StatusContestacao status;
        private String respostaOrganizador;

        public ContestacaoPresenca(int id, int idUsuario, int idEvento, Integer idSala,
                                   String textoJustificativa, String caminhoImagemProva) {
            this.id = id;
            this.idUsuario = idUsuario;
            this.idEvento = idEvento;
            this.idSala = idSala;
            this.textoJustificativa = textoJustificativa;
            this.caminhoImagemProva = caminhoImagemProva;
            this.status = StatusContestacao.PENDENTE;
        }

        public int getId() { return id; }
        public int getIdUsuario() { return idUsuario; }
        public int getIdEvento() { return idEvento; }
        public Integer getIdSala() { return idSala; }
        public String getTextoJustificativa() { return textoJustificativa; }
        public String getCaminhoImagemProva() { return caminhoImagemProva; }
        public StatusContestacao getStatus() { return status; }
        public void setStatus(StatusContestacao status) { this.status = status; }
        public String getRespostaOrganizador() { return respostaOrganizador; }
        public void setRespostaOrganizador(String respostaOrganizador) { this.respostaOrganizador = respostaOrganizador; }

        @Override
        public String toString() {
            return String.format("[Contestacao #%d] Usuario ID:%d | Evento ID:%d | Sala ID:%s | Status:%s | Texto: '%s' | Prova: %s",
                    id, idUsuario, idEvento, idSala == null ? "Evento Principal" : idSala, status, textoJustificativa, caminhoImagemProva);
        }
    }

    static class Patrocinador {
        private final int id;
        private String nome;
        private String logo;
        private String telefone;
        private String email;
        private String descricao;

        public Patrocinador(int id, String nome, String logo, String telefone, String email, String descricao) {
            this.id = id;
            this.nome = nome;
            this.logo = logo;
            this.telefone = telefone;
            this.email = email;
            this.descricao = descricao;
        }

        public int getId() { return id; }
        public String getNome() { return nome; }
        public void setNome(String nome) { this.nome = nome; }
        public String getLogo() { return logo; }
        public void setLogo(String logo) { this.logo = logo; }
        public String getTelefone() { return telefone; }
        public void setTelefone(String telefone) { this.telefone = telefone; }
        public String getEmail() { return email; }
        public void setEmail(String email) { this.email = email; }
        public String getDescricao() { return descricao; }
        public void setDescricao(String descricao) { this.descricao = descricao; }

        @Override
        public String toString() {
            return String.format("[Patrocinador #%d] %s | Email: %s | Tel: %s | Desc: %s",
                    id, nome, email, telefone, descricao);
        }
    }

    static class PatrocinioEvento {
        private final int id;
        private final int idEvento;
        private final int idPatrocinador;
        private StatusAprovacao status;
        private String motivoExclusao;

        public PatrocinioEvento(int id, int idEvento, int idPatrocinador, StatusAprovacao status) {
            this.id = id;
            this.idEvento = idEvento;
            this.idPatrocinador = idPatrocinador;
            this.status = status;
        }

        public int getId() { return id; }
        public int getIdEvento() { return idEvento; }
        public int getIdPatrocinador() { return idPatrocinador; }
        public StatusAprovacao getStatus() { return status; }
        public void setStatus(StatusAprovacao status) { this.status = status; }
        public String getMotivoExclusao() { return motivoExclusao; }
        public void setMotivoExclusao(String motivoExclusao) { this.motivoExclusao = motivoExclusao; }
    }

    static class Questao {
        private final int id;
        private String descricao;
        private TipoQuestao tipo;
        private List<String> opcoes = new ArrayList<>();

        public Questao(int id, String descricao, TipoQuestao tipo, List<String> opcoes) {
            this.id = id;
            this.descricao = descricao;
            this.tipo = tipo;
            if (opcoes != null) this.opcoes.addAll(opcoes);
        }

        public int getId() { return id; }
        public String getDescricao() { return descricao; }
        public void setDescricao(String descricao) { this.descricao = descricao; }
        public TipoQuestao getTipo() { return tipo; }
        public void setTipo(TipoQuestao tipo) { this.tipo = tipo; }
        public List<String> getOpcoes() { return opcoes; }
    }

    static class Formulario {
        private final int id;
        private final int idEvento;
        private final int idCriador;
        private String nome;
        private String descricao;
        private String banner;
        private String tipoFormulario; // INSCRICAO ou AVALIACAO
        private final Map<Integer, Questao> questoes = new LinkedHashMap<>();

        public Formulario(int id, int idEvento, int idCriador, String nome,
                          String descricao, String banner, String tipoFormulario) {
            this.id = id;
            this.idEvento = idEvento;
            this.idCriador = idCriador;
            this.nome = nome;
            this.descricao = descricao;
            this.banner = banner;
            this.tipoFormulario = tipoFormulario;
        }

        public int getId() { return id; }
        public int getIdEvento() { return idEvento; }
        public int getIdCriador() { return idCriador; }
        public String getNome() { return nome; }
        public void setNome(String nome) { this.nome = nome; }
        public String getDescricao() { return descricao; }
        public void setDescricao(String descricao) { this.descricao = descricao; }
        public String getBanner() { return banner; }
        public void setBanner(String banner) { this.banner = banner; }
        public String getTipoFormulario() { return tipoFormulario; }
        public Map<Integer, Questao> getQuestoes() { return questoes; }
    }

    static class RespostaFormulario {
        private final int id;
        private final int idUsuario;
        private final int idFormulario;
        private final Map<Integer, String> respostasPorQuestao = new LinkedHashMap<>();
        private final LocalDateTime dataEnvio = LocalDateTime.now();

        public RespostaFormulario(int id, int idUsuario, int idFormulario, Map<Integer, String> respostas) {
            this.id = id;
            this.idUsuario = idUsuario;
            this.idFormulario = idFormulario;
            this.respostasPorQuestao.putAll(respostas);
        }

        public int getId() { return id; }
        public int getIdUsuario() { return idUsuario; }
        public int getIdFormulario() { return idFormulario; }
        public Map<Integer, String> getRespostasPorQuestao() { return respostasPorQuestao; }
        public LocalDateTime getDataEnvio() { return dataEnvio; }
    }

    static class Comentario {
        private final int id;
        private final int idUsuario;
        private final Integer idEvento; // null = feed geral da plataforma
        private String texto;
        private int likes;
        private boolean denunciado;
        private String motivoDenuncia;
        private boolean removido;
        private final LocalDateTime dataCriacao = LocalDateTime.now();

        public Comentario(int id, int idUsuario, Integer idEvento, String texto) {
            this.id = id;
            this.idUsuario = idUsuario;
            this.idEvento = idEvento;
            this.texto = texto;
            this.likes = 0;
            this.denunciado = false;
            this.removido = false;
        }

        public int getId() { return id; }
        public int getIdUsuario() { return idUsuario; }
        public Integer getIdEvento() { return idEvento; }
        public String getTexto() { return texto; }
        public void setTexto(String texto) { this.texto = texto; }
        public int getLikes() { return likes; }
        public void curtir() { this.likes++; }
        public boolean isDenunciado() { return denunciado; }
        public void denunciar(String motivo) {
            this.denunciado = true;
            this.motivoDenuncia = motivo;
        }
        public String getMotivoDenuncia() { return motivoDenuncia; }
        public boolean isRemovido() { return removido; }
        public void setRemovido(boolean removido) { this.removido = removido; }
        public LocalDateTime getDataCriacao() { return dataCriacao; }
    }

    static class Cracha {
        private final int idUsuario;
        private final int idEvento;
        private String nomeExibicao;
        private String papelOuAcao;
        private String instituicaoOuEmpresa;

        public Cracha(int idUsuario, int idEvento, String nomeExibicao, String papelOuAcao, String instituicaoOuEmpresa) {
            this.idUsuario = idUsuario;
            this.idEvento = idEvento;
            this.nomeExibicao = nomeExibicao;
            this.papelOuAcao = papelOuAcao;
            this.instituicaoOuEmpresa = instituicaoOuEmpresa;
        }

        public String getNomeExibicao() { return nomeExibicao; }
        public void setNomeExibicao(String nomeExibicao) { this.nomeExibicao = nomeExibicao; }
        public String getPapelOuAcao() { return papelOuAcao; }
        public void setPapelOuAcao(String papelOuAcao) { this.papelOuAcao = papelOuAcao; }
        public String getInstituicaoOuEmpresa() { return instituicaoOuEmpresa; }
        public void setInstituicaoOuEmpresa(String instituicaoOuEmpresa) { this.instituicaoOuEmpresa = instituicaoOuEmpresa; }

        public String renderizar(String nomeEvento) {
            return String.format(
                "========================================%n" +
                "             CRACHA SIGEVENTO           %n" +
                " Evento : %s%n" +
                " Nome   : %s%n" +
                " Acao   : %s%n" +
                " Org    : %s%n" +
                " Cod    : EVT-%d-USR-%d%n" +
                "========================================",
                nomeEvento, nomeExibicao, papelOuAcao,
                instituicaoOuEmpresa == null || instituicaoOuEmpresa.isBlank() ? "N/A" : instituicaoOuEmpresa,
                idEvento, idUsuario
            );
        }
    }

    static class Certificado {
        private final String codigoVerificacao;
        private final String nomeParticipante;
        private final String cpfParticipante;
        private final String nomeEvento;
        private final int horasEvento;
        private final LocalDate dataEmissao;

        public Certificado(String codigoVerificacao, String nomeParticipante, String cpfParticipante,
                           String nomeEvento, int horasEvento) {
            this.codigoVerificacao = codigoVerificacao;
            this.nomeParticipante = nomeParticipante;
            this.cpfParticipante = cpfParticipante;
            this.nomeEvento = nomeEvento;
            this.horasEvento = horasEvento;
            this.dataEmissao = LocalDate.now();
        }

        public String renderizar() {
            return String.format(
                "****************************************************%n" +
                "               CERTIFICADO DE PARTICIPACAO          %n" +
                " Certificamos que %s (CPF: %s)%n" +
                " participou do evento '%s',%n" +
                " com carga horaria total de %d hora(s).%n" +
                " Data de emissao: %s%n" +
                " Codigo de verificacao: %s%n" +
                "****************************************************",
                nomeParticipante, cpfParticipante, nomeEvento, horasEvento, dataEmissao, codigoVerificacao
            );
        }
    }

    // =========================================================================
    // CAMADA DE SERVICO E REGRAS DE NEGOCIO (SigEventoService)
    // =========================================================================

    static class SigEventoService {
        private int seqUsuario = 1;
        private int seqLocal = 1;
        private int seqEvento = 1;
        private int seqSala = 1;
        private int seqInscricaoEvento = 1;
        private int seqInscricaoSala = 1;
        private int seqContestacao = 1;
        private int seqPatrocinador = 1;
        private int seqPatrocinio = 1;
        private int seqFormulario = 1;
        private int seqQuestao = 1;
        private int seqResposta = 1;
        private int seqComentario = 1;

        private final Map<Integer, Usuario> usuarios = new LinkedHashMap<>();
        private final Map<Integer, LocalEvento> locais = new LinkedHashMap<>();
        private final Map<Integer, Evento> eventos = new LinkedHashMap<>();
        private final Map<Integer, SalaTematica> salas = new LinkedHashMap<>();
        private final Map<Integer, InscricaoEvento> inscricoesEvento = new LinkedHashMap<>();
        private final Map<Integer, InscricaoSala> inscricoesSala = new LinkedHashMap<>();
        private final Map<Integer, ContestacaoPresenca> contestacoes = new LinkedHashMap<>();
        private final Map<Integer, Patrocinador> patrocinadores = new LinkedHashMap<>();
        private final Map<Integer, PatrocinioEvento> patrociniosEvento = new LinkedHashMap<>();
        private final Map<Integer, Formulario> formularios = new LinkedHashMap<>();
        private final List<RespostaFormulario> respostasFormularios = new ArrayList<>();
        private final Map<Integer, Comentario> comentarios = new LinkedHashMap<>();
        private final Map<String, Cracha> crachas = new LinkedHashMap<>();
        private final List<String> caixaMensagensNotificacoes = new ArrayList<>();

        private Usuario usuarioLogado;

        public SigEventoService() {
            carregarDadosIniciais();
        }

        private void carregarDadosIniciais() {
            Usuario gerente = cadastrarUsuario("111.111.111-11", "11.111.111", "Tallys Aureliano",
                    "Masculino", LocalDate.of(1998, 5, 12), "gerente@sigevento.br", "(84) 99999-0001",
                    "123456", PerfilUsuario.GERENTE);
            Usuario org = cadastrarUsuario("222.222.222-22", "22.222.222", "Italo Mauricio",
                    "Masculino", LocalDate.of(1999, 8, 20), "organizador@sigevento.br", "(84) 99999-0002",
                    "123456", PerfilUsuario.ORGANIZADOR);
            Usuario part = cadastrarUsuario("333.333.333-33", "33.333.333", "Dayanne Xavier",
                    "Feminino", LocalDate.of(2000, 3, 15), "participante@sigevento.br", "(84) 99999-0003",
                    "123456", PerfilUsuario.PARTICIPANTE);

            LocalEvento local1 = new LocalEvento(seqLocal++, "Auditorio Central UFRN", "Av. Senador Salgado Filho",
                    "3000", "Natal", "RN", "59078-970", "Proximo a Reitoria");
            locais.put(local1.getId(), local1);

            Evento ev1 = new Evento(seqEvento++, org.getId(), "Semana de Engenharia de Software",
                    "Evento academico sobre arquitetura, requisitos e testes.",
                    LocalDateTime.now().plusDays(5).withHour(8).withMinute(0),
                    LocalDateTime.now().plusDays(7).withHour(18).withMinute(0),
                    10, 200, 20, local1.getId(), "https://sigevento.br/ses",
                    "banner_ses.png", "logo_ses.png", TipoEvento.PUBLICO, StatusAprovacao.APROVADO);
            ev1.setMinimoPresencasSalasParaEventoPrincipal(1);
            eventos.put(ev1.getId(), ev1);

            SalaTematica sala1 = new SalaTematica(seqSala++, ev1.getId(), "Workshop Java & Arquitetura Limpa",
                    LocalDateTime.now().plusDays(5).withHour(10).withMinute(0),
                    LocalDateTime.now().plusDays(5).withHour(12).withMinute(0),
                    5, 40, local1.getId(), "https://sigevento.br/ses/sala1",
                    "sala1.png", "logo_sala1.png", "Prof. Taciano Silva",
                    List.of("Clean Architecture na Pratica", "Domain-Driven Design"));
            salas.put(sala1.getId(), sala1);

            Patrocinador pat = new Patrocinador(seqPatrocinador++, "TechBrasil Solucoes", "logo_tech.png",
                    "(84) 3333-4444", "contato@techbrasil.com", "Patrocinadora oficial de tecnologia");
            patrocinadores.put(pat.getId(), pat);
            patrociniosEvento.put(seqPatrocinio, new PatrocinioEvento(seqPatrocinio++, ev1.getId(), pat.getId(), StatusAprovacao.APROVADO));

            Formulario formAvaliacao = new Formulario(seqFormulario++, ev1.getId(), org.getId(),
                    "Avaliacao Geral do Evento", "Sua opiniao ajuda a melhorar as proximas edicoes.",
                    "banner_form.png", "AVALIACAO");
            formAvaliacao.getQuestoes().put(seqQuestao, new Questao(seqQuestao++,
                    "Como voce avalia a organizacao do evento (1 a 5)?", TipoQuestao.ESCALA, List.of("1", "2", "3", "4", "5")));
            formAvaliacao.getQuestoes().put(seqQuestao, new Questao(seqQuestao++,
                    "Deixe sugestoes ou comentarios:", TipoQuestao.ABERTA, List.of()));
            formularios.put(formAvaliacao.getId(), formAvaliacao);

            inscreverUsuarioNoEvento(part.getId(), ev1.getId(), "Ouvinte");
            comentarios.put(seqComentario, new Comentario(seqComentario++, part.getId(), ev1.getId(),
                    "Excelente programacao da Semana de Engenharia de Software!"));
        }

        // ---------------- AUTENTICACAO E SESSAO (RNF01) ----------------

        public boolean login(String email, String senha) {
            for (Usuario u : usuarios.values()) {
                if (u.getEmail().equalsIgnoreCase(email.trim()) && u.autenticar(senha)) {
                    this.usuarioLogado = u;
                    return true;
                }
            }
            return false;
        }

        public void logout() {
            this.usuarioLogado = null;
        }

        public Usuario getUsuarioLogado() {
            return usuarioLogado;
        }

        private void exigirAutenticacao() {
            if (usuarioLogado == null) {
                throw new SecurityException("Acesso negado: nenhum usuario autenticado.");
            }
        }

        private void exigirPerfil(PerfilUsuario... permitidos) {
            exigirAutenticacao();
            for (PerfilUsuario p : permitidos) {
                if (usuarioLogado.getPerfil() == p) return;
            }
            throw new SecurityException("Permissao insuficiente para o perfil " + usuarioLogado.getPerfil().getDescricao());
        }

        // ---------------- MODULO USUARIOS (RF001 a RF005.1) ----------------

        public Usuario cadastrarUsuario(String cpf, String rg, String nome, String genero,
                                        LocalDate dataNascimento, String email, String telefone,
                                        String senha, PerfilUsuario perfil) {
            for (Usuario existente : usuarios.values()) {
                if (existente.isAtivo() && (existente.getEmail().equalsIgnoreCase(email.trim()) || existente.getCpf().equals(cpf))) {
                    throw new IllegalArgumentException("Ja existe usuario ativo com este e-mail ou CPF.");
                }
            }
            Usuario novo = new Usuario(seqUsuario++, cpf, rg, nome, genero, dataNascimento, email, telefone, senha, perfil);
            usuarios.put(novo.getId(), novo);
            return novo;
        }

        public List<Usuario> buscarUsuarios(String nome, Integer idade, String genero, String cpf, String rg) {
            exigirPerfil(PerfilUsuario.GERENTE, PerfilUsuario.ORGANIZADOR);
            return usuarios.values().stream()
                    .filter(Usuario::isAtivo)
                    .filter(u -> nome == null || nome.isBlank() || u.getNome().toLowerCase().contains(nome.toLowerCase()))
                    .filter(u -> idade == null || u.getIdade() == idade)
                    .filter(u -> genero == null || genero.isBlank() || u.getGenero().equalsIgnoreCase(genero))
                    .filter(u -> cpf == null || cpf.isBlank() || u.getCpf().contains(cpf))
                    .filter(u -> rg == null || rg.isBlank() || u.getRg().contains(rg))
                    .collect(Collectors.toList());
        }

        public Usuario visualizarUsuarioEspecifico(int idAlvo) {
            exigirAutenticacao();
            Usuario alvo = usuarios.get(idAlvo);
            if (alvo == null || !alvo.isAtivo()) throw new NoSuchElementException("Usuario nao encontrado.");

            if (usuarioLogado.getId() == idAlvo || usuarioLogado.getPerfil() == PerfilUsuario.GERENTE) {
                return alvo;
            }
            if (usuarioLogado.getPerfil() == PerfilUsuario.ORGANIZADOR) {
                boolean inscritoEmEventoDoOrganizador = inscricoesEvento.values().stream()
                        .filter(i -> i.isAtiva() && i.getIdUsuario() == idAlvo)
                        .anyMatch(i -> {
                            Evento ev = eventos.get(i.getIdEvento());
                            return ev != null && ev.getIdOrganizador() == usuarioLogado.getId();
                        });
                if (inscritoEmEventoDoOrganizador) return alvo;
            }
            throw new SecurityException("Voce nao tem permissao para visualizar este usuario.");
        }

        public void alterarUsuario(int idAlvo, String novoNome, String novoTelefone, String novoGenero, String novaSenha) {
            exigirAutenticacao();
            if (usuarioLogado.getId() != idAlvo && usuarioLogado.getPerfil() != PerfilUsuario.GERENTE) {
                throw new SecurityException("Apenas o proprio usuario ou o Gerente pode alterar estes dados.");
            }
            Usuario alvo = usuarios.get(idAlvo);
            if (alvo == null || !alvo.isAtivo()) throw new NoSuchElementException("Usuario nao encontrado.");
            if (novoNome != null && !novoNome.isBlank()) alvo.setNome(novoNome);
            if (novoTelefone != null && !novoTelefone.isBlank()) alvo.setTelefone(novoTelefone);
            if (novoGenero != null && !novoGenero.isBlank()) alvo.setGenero(novoGenero);
            if (novaSenha != null && !novaSenha.isBlank()) alvo.setSenhaPlana(novaSenha);
        }

        public void excluirConta(int idAlvo) {
            exigirAutenticacao();
            if (usuarioLogado.getId() != idAlvo && usuarioLogado.getPerfil() != PerfilUsuario.GERENTE) {
                throw new SecurityException("Apenas o proprio usuario ou o Gerente pode excluir a conta.");
            }
            Usuario alvo = usuarios.get(idAlvo);
            if (alvo == null || !alvo.isAtivo()) throw new NoSuchElementException("Usuario nao encontrado.");
            alvo.setAtivo(false);
            if (usuarioLogado.getId() == idAlvo) logout();
        }

        // ---------------- MODULO LOCAIS (RF036, RF037) ----------------

        public LocalEvento inserirLocal(String nomeLocal, String nomeRua, String numero,
                                        String cidade, String estado, String cep, String referencia) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            LocalEvento local = new LocalEvento(seqLocal++, nomeLocal, nomeRua, numero, cidade, estado, cep, referencia);
            locais.put(local.getId(), local);
            return local;
        }

        public void alterarLocal(int idLocal, String novoNome, String novaRua, String novoNumero,
                                 String novaCidade, String novoEstado, String novoCep, String novaRef) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            LocalEvento local = locais.get(idLocal);
            if (local == null) throw new NoSuchElementException("Local nao encontrado.");
            if (novoNome != null && !novoNome.isBlank()) local.setNomeLocal(novoNome);
            if (novaRua != null && !novaRua.isBlank()) local.setNomeRua(novaRua);
            if (novoNumero != null && !novoNumero.isBlank()) local.setNumero(novoNumero);
            if (novaCidade != null && !novaCidade.isBlank()) local.setCidade(novaCidade);
            if (novoEstado != null && !novoEstado.isBlank()) local.setEstado(novoEstado);
            if (novoCep != null && !novoCep.isBlank()) local.setCep(novoCep);
            if (novaRef != null && !novaRef.isBlank()) local.setReferencia(novaRef);
        }

        public Collection<LocalEvento> listarLocais() {
            return locais.values();
        }

        // ---------------- MODULO EVENTOS E SALAS (RF011 a RF019, RF029) ----------------

        public Evento inserirEvento(String nome, String descricao, LocalDateTime inicio, LocalDateTime fim,
                                    int qtdMin, int qtdMax, int qtdHoras, int idLocal, String url,
                                    String imagens, String logo, TipoEvento tipo) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            if (!locais.containsKey(idLocal)) throw new IllegalArgumentException("Local informado nao existe.");
            if (fim.isBefore(inicio)) throw new IllegalArgumentException("Data de fim deve ser posterior ao inicio.");
            if (qtdMax < qtdMin) throw new IllegalArgumentException("Quantidade maxima menor que a minima.");

            StatusAprovacao statusInicial = (usuarioLogado.getPerfil() == PerfilUsuario.GERENTE)
                    ? StatusAprovacao.APROVADO : StatusAprovacao.PENDENTE_APROVACAO;

            Evento ev = new Evento(seqEvento++, usuarioLogado.getId(), nome, descricao, inicio, fim,
                    qtdMin, qtdMax, qtdHoras, idLocal, url, imagens, logo, tipo, statusInicial);
            eventos.put(ev.getId(), ev);
            return ev;
        }

        public void aprovarOuRejeitarEvento(int idEvento, boolean aprovar) {
            exigirPerfil(PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            ev.setStatus(aprovar ? StatusAprovacao.APROVADO : StatusAprovacao.REJEITADO);
        }

        public void alterarEvento(int idEvento, String novoNome, String novaDesc, Integer novasHoras, Integer novoMax) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);
            if (novoNome != null && !novoNome.isBlank()) ev.setNome(novoNome);
            if (novaDesc != null && !novaDesc.isBlank()) ev.setDescricao(novaDesc);
            if (novasHoras != null && novasHoras > 0) ev.setQuantidadeHoras(novasHoras);
            if (novoMax != null && novoMax >= ev.getQuantidadeMin()) ev.setQuantidadeMax(novoMax);
        }

        public void solicitarOuExecutarExclusaoEvento(int idEvento, String motivo) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);
            ev.setMotivoExclusao(motivo);
            if (usuarioLogado.getPerfil() == PerfilUsuario.GERENTE) {
                executarExclusaoEventoENotificar(ev);
            } else {
                ev.setStatus(StatusAprovacao.EXCLUSAO_PENDENTE);
                caixaMensagensNotificacoes.add("[PARA GERENTE] Solicitacao de exclusao do evento #" + ev.getId()
                        + " (" + ev.getNome() + "). Motivo: " + motivo);
            }
        }

        public void aprovarExclusaoEvento(int idEvento) {
            exigirPerfil(PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            executarExclusaoEventoENotificar(ev);
        }

        private void executarExclusaoEventoENotificar(Evento ev) {
            ev.setStatus(StatusAprovacao.EXCLUIDO);
            for (InscricaoEvento ins : inscricoesEvento.values()) {
                if (ins.isAtiva() && ins.getIdEvento() == ev.getId()) {
                    Usuario u = usuarios.get(ins.getIdUsuario());
                    if (u != null) {
                        caixaMensagensNotificacoes.add("[EMAIL PARA " + u.getEmail() + "] O evento '"
                                + ev.getNome() + "' foi excluido. Motivo: " + ev.getMotivoExclusao());
                    }
                }
            }
        }

        public void convidarParticipanteEventoPrivado(int idEvento, String emailConvidado) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);
            ev.getEmailsConvidados().add(emailConvidado.toLowerCase().trim());
            caixaMensagensNotificacoes.add("[CONVITE EMAIL PARA " + emailConvidado + "] Voce foi convidado para o evento privado '" + ev.getNome() + "'.");
        }

        public List<Evento> listarEventosVisiveis(LocalDate filtroData, Integer filtroIdLocal) {
            exigirAutenticacao();
            return eventos.values().stream()
                    .filter(ev -> ev.getStatus() != StatusAprovacao.EXCLUIDO)
                    .filter(ev -> podeVisualizarEvento(ev, usuarioLogado))
                    .filter(ev -> filtroData == null || !filtroData.isBefore(ev.getDataInicio().toLocalDate())
                            && !filtroData.isAfter(ev.getDataFim().toLocalDate()))
                    .filter(ev -> filtroIdLocal == null || ev.getIdLocal() == filtroIdLocal)
                    .sorted(Comparator.comparing(Evento::getDataInicio))
                    .collect(Collectors.toList());
        }

        private boolean podeVisualizarEvento(Evento ev, Usuario u) {
            if (u.getPerfil() == PerfilUsuario.GERENTE || ev.getIdOrganizador() == u.getId()) return true;
            if (ev.getStatus() != StatusAprovacao.APROVADO && ev.getStatus() != StatusAprovacao.EXCLUSAO_PENDENTE) return false;
            if (ev.getTipo() == TipoEvento.PUBLICO) return true;
            return ev.getEmailsConvidados().contains(u.getEmail());
        }

        public SalaTematica inserirSalaTematica(int idEvento, String nome, LocalDateTime inicio, LocalDateTime fim,
                                                int min, int max, int idLocal, String url, String img,
                                                String logo, String palestrante, List<String> artigos) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);
            if (!locais.containsKey(idLocal)) throw new IllegalArgumentException("Local invalido.");
            SalaTematica sala = new SalaTematica(seqSala++, idEvento, nome, inicio, fim, min, max, idLocal,
                    url, img, logo, palestrante, artigos);
            salas.put(sala.getId(), sala);
            return sala;
        }

        public void alterarSalaTematica(int idSala, String novoNome, String novoPalestrante, String novoArtigo) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            SalaTematica sala = obterSala(idSala);
            validarDonoOuGerente(obterEvento(sala.getIdEvento()));
            if (novoNome != null && !novoNome.isBlank()) sala.setNome(novoNome);
            if (novoPalestrante != null && !novoPalestrante.isBlank()) sala.setPalestrante(novoPalestrante);
            if (novoArtigo != null && !novoArtigo.isBlank()) sala.getArtigos().add(novoArtigo);
        }

        public void solicitarOuExecutarExclusaoSala(int idSala, String motivo) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            SalaTematica sala = obterSala(idSala);
            validarDonoOuGerente(obterEvento(sala.getIdEvento()));
            sala.setMotivoExclusao(motivo);
            if (usuarioLogado.getPerfil() == PerfilUsuario.GERENTE) {
                executarExclusaoSalaENotificar(sala);
            } else {
                sala.setStatus(StatusAprovacao.EXCLUSAO_PENDENTE);
                caixaMensagensNotificacoes.add("[PARA GERENTE] Solicitacao de exclusao da sala #" + sala.getId()
                        + " (" + sala.getNome() + "). Motivo: " + motivo);
            }
        }

        public void aprovarExclusaoSala(int idSala) {
            exigirPerfil(PerfilUsuario.GERENTE);
            executarExclusaoSalaENotificar(obterSala(idSala));
        }

        private void executarExclusaoSalaENotificar(SalaTematica sala) {
            sala.setStatus(StatusAprovacao.EXCLUIDO);
            for (InscricaoSala is : inscricoesSala.values()) {
                if (is.getIdSala() == sala.getId()) {
                    Usuario u = usuarios.get(is.getIdUsuario());
                    if (u != null) {
                        caixaMensagensNotificacoes.add("[EMAIL PARA " + u.getEmail() + "] A sala tematica '"
                                + sala.getNome() + "' foi excluida. Motivo: " + sala.getMotivoExclusao());
                    }
                }
            }
        }

        public List<SalaTematica> listarSalasDoEvento(int idEvento) {
            exigirAutenticacao();
            Evento ev = obterEvento(idEvento);
            if (!podeVisualizarEvento(ev, usuarioLogado)) {
                throw new SecurityException("Evento privado: acesso restrito.");
            }
            return salas.values().stream()
                    .filter(s -> s.getIdEvento() == idEvento && s.getStatus() != StatusAprovacao.EXCLUIDO)
                    .collect(Collectors.toList());
        }

        // ---------------- INSCRICOES, PRESENCAS, CERTIFICADOS E CRACHAS (RF020 - RF024, RF038 - RF039.1) ----------------

        public InscricaoEvento realizarInscricaoPropria(int idEvento, String tipoParticipacao) {
            exigirAutenticacao();
            return inscreverUsuarioNoEvento(usuarioLogado.getId(), idEvento, tipoParticipacao);
        }

        public InscricaoEvento adicionarInscricaoPeloGerente(int idUsuario, int idEvento, String tipoParticipacao) {
            exigirPerfil(PerfilUsuario.GERENTE);
            return inscreverUsuarioNoEvento(idUsuario, idEvento, tipoParticipacao);
        }

        private InscricaoEvento inscreverUsuarioNoEvento(int idUsuario, int idEvento, String tipoParticipacao) {
            Usuario u = usuarios.get(idUsuario);
            if (u == null || !u.isAtivo()) throw new NoSuchElementException("Usuario nao encontrado.");
            Evento ev = obterEvento(idEvento);
            if (ev.getStatus() == StatusAprovacao.EXCLUIDO || ev.getStatus() == StatusAprovacao.REJEITADO) {
                throw new IllegalStateException("Evento indisponivel para inscricoes.");
            }
            if (ev.getTipo() == TipoEvento.PRIVADO && !ev.getEmailsConvidados().contains(u.getEmail())
                    && u.getPerfil() != PerfilUsuario.GERENTE) {
                throw new SecurityException("Evento privado: usuario nao foi convidado.");
            }
            long inscritosAtivos = inscricoesEvento.values().stream()
                    .filter(i -> i.isAtiva() && i.getIdEvento() == idEvento).count();
            if (inscritosAtivos >= ev.getQuantidadeMax()) {
                throw new IllegalStateException("Limite maximo de inscricoes atingido.");
            }
            boolean jaInscrito = inscricoesEvento.values().stream()
                    .anyMatch(i -> i.isAtiva() && i.getIdEvento() == idEvento && i.getIdUsuario() == idUsuario);
            if (jaInscrito) {
                throw new IllegalStateException("Usuario ja inscrito neste evento.");
            }
            InscricaoEvento ins = new InscricaoEvento(seqInscricaoEvento++, idUsuario, idEvento,
                    (tipoParticipacao == null || tipoParticipacao.isBlank()) ? "Participante" : tipoParticipacao);
            inscricoesEvento.put(ins.getId(), ins);

            String chaveCracha = idEvento + ":" + idUsuario;
            crachas.putIfAbsent(chaveCracha, new Cracha(idUsuario, idEvento, u.getNome(), ins.getTipoParticipacao(), "Comunidade"));
            return ins;
        }

        public void cancelarInscricao(int idEvento) {
            exigirAutenticacao();
            InscricaoEvento ins = inscricoesEvento.values().stream()
                    .filter(i -> i.isAtiva() && i.getIdEvento() == idEvento && i.getIdUsuario() == usuarioLogado.getId())
                    .findFirst()
                    .orElseThrow(() -> new NoSuchElementException("Inscricao ativa nao encontrada."));
            ins.cancelar();
        }

        public InscricaoSala inscreverEmSala(int idSala) {
            exigirAutenticacao();
            SalaTematica sala = obterSala(idSala);
            boolean inscritoNoEvento = inscricoesEvento.values().stream()
                    .anyMatch(i -> i.isAtiva() && i.getIdEvento() == sala.getIdEvento() && i.getIdUsuario() == usuarioLogado.getId());
            if (!inscritoNoEvento) {
                throw new IllegalStateException("E necessario estar inscrito no evento principal antes de se inscrever na sala.");
            }
            boolean jaNaSala = inscricoesSala.values().stream()
                    .anyMatch(is -> is.getIdSala() == idSala && is.getIdUsuario() == usuarioLogado.getId());
            if (jaNaSala) throw new IllegalStateException("Usuario ja inscrito nesta sala.");

            InscricaoSala is = new InscricaoSala(seqInscricaoSala++, usuarioLogado.getId(), idSala);
            inscricoesSala.put(is.getId(), is);
            return is;
        }

        public void marcarPresencaEvento(int idEvento, int idParticipante) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);
            InscricaoEvento ins = inscricoesEvento.values().stream()
                    .filter(i -> i.isAtiva() && i.getIdEvento() == idEvento && i.getIdUsuario() == idParticipante)
                    .findFirst()
                    .orElseThrow(() -> new NoSuchElementException("Participante nao inscrito no evento."));
            ins.marcarPresenca();
        }

        public void marcarPresencaSala(int idSala, int idParticipante) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            SalaTematica sala = obterSala(idSala);
            Evento ev = obterEvento(sala.getIdEvento());
            validarDonoOuGerente(ev);

            InscricaoSala is = inscricoesSala.values().stream()
                    .filter(item -> item.getIdSala() == idSala && item.getIdUsuario() == idParticipante)
                    .findFirst()
                    .orElseGet(() -> {
                        InscricaoSala nova = new InscricaoSala(seqInscricaoSala++, idParticipante, idSala);
                        inscricoesSala.put(nova.getId(), nova);
                        return nova;
                    });
            is.marcarPresenca();
            verificarPresencaAutomaticaNoEvento(ev, idParticipante);
        }

        public void configurarPresencaAutomatica(int idEvento, int qtdMinimaSalas) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);
            if (qtdMinimaSalas < 1) throw new IllegalArgumentException("Quantidade deve ser >= 1.");
            ev.setMinimoPresencasSalasParaEventoPrincipal(qtdMinimaSalas);
        }

        private void verificarPresencaAutomaticaNoEvento(Evento ev, int idParticipante) {
            int minimo = ev.getMinimoPresencasSalasParaEventoPrincipal();
            if (minimo <= 0) return;

            Set<Integer> idsSalasDoEvento = salas.values().stream()
                    .filter(s -> s.getIdEvento() == ev.getId())
                    .map(SalaTematica::getId)
                    .collect(Collectors.toSet());

            long presencasEmSalas = inscricoesSala.values().stream()
                    .filter(is -> is.isPresencaConfirmada()
                            && is.getIdUsuario() == idParticipante
                            && idsSalasDoEvento.contains(is.getIdSala()))
                    .count();

            if (presencasEmSalas >= minimo) {
                inscricoesEvento.values().stream()
                        .filter(i -> i.isAtiva() && i.getIdEvento() == ev.getId() && i.getIdUsuario() == idParticipante)
                        .findFirst()
                        .ifPresent(InscricaoEvento::marcarPresenca);
            }
        }

        public ContestacaoPresenca contestarPresenca(int idEvento, Integer idSala, String texto, String imagemProva) {
            exigirPerfil(PerfilUsuario.PARTICIPANTE);
            obterEvento(idEvento);
            if (texto == null || texto.isBlank() || imagemProva == null || imagemProva.isBlank()) {
                throw new IllegalArgumentException("Texto explicativo e imagem de prova sao obrigatorios.");
            }
            ContestacaoPresenca c = new ContestacaoPresenca(seqContestacao++, usuarioLogado.getId(), idEvento, idSala, texto, imagemProva);
            contestacoes.put(c.getId(), c);
            caixaMensagensNotificacoes.add("[CONTESTACAO #" + c.getId() + "] Participante " + usuarioLogado.getNome()
                    + " contestou presenca no evento #" + idEvento);
            return c;
        }

        public void analisarContestacao(int idContestacao, boolean deferir, String resposta) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            ContestacaoPresenca c = contestacoes.get(idContestacao);
            if (c == null) throw new NoSuchElementException("Contestacao nao encontrada.");
            Evento ev = obterEvento(c.getIdEvento());
            validarDonoOuGerente(ev);

            c.setRespostaOrganizador(resposta);
            if (deferir) {
                c.setStatus(StatusContestacao.DEFERIDA);
                if (c.getIdSala() != null) {
                    marcarPresencaSala(c.getIdSala(), c.getIdUsuario());
                } else {
                    marcarPresencaEvento(c.getIdEvento(), c.getIdUsuario());
                }
            } else {
                c.setStatus(StatusContestacao.INDEFERIDA);
            }
        }

        public List<ContestacaoPresenca> listarContestacoesDoEvento(int idEvento) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            return contestacoes.values().stream()
                    .filter(c -> c.getIdEvento() == idEvento)
                    .collect(Collectors.toList());
        }

        public Certificado gerarCertificado(int idEvento) {
            exigirAutenticacao();
            Evento ev = obterEvento(idEvento);
            InscricaoEvento ins = inscricoesEvento.values().stream()
                    .filter(i -> i.isAtiva() && i.getIdEvento() == idEvento && i.getIdUsuario() == usuarioLogado.getId())
                    .findFirst()
                    .orElseThrow(() -> new NoSuchElementException("Inscricao nao encontrada para este evento."));

            if (!ins.isPresencaConfirmada()) {
                throw new IllegalStateException("Certificado disponivel apenas apos confirmacao de presenca no evento principal.");
            }
            String codigo = "CERT-" + idEvento + "-" + usuarioLogado.getId() + "-"
                    + SegurancaUtil.hashSenha(idEvento + ":" + usuarioLogado.getCpf()).substring(0, 8).toUpperCase();
            return new Certificado(codigo, usuarioLogado.getNome(), usuarioLogado.getCpf(), ev.getNome(), ev.getQuantidadeHoras());
        }

        public Cracha visualizarCracha(int idEvento) {
            exigirAutenticacao();
            Evento ev = obterEvento(idEvento);
            boolean inscrito = inscricoesEvento.values().stream()
                    .anyMatch(i -> i.isAtiva() && i.getIdEvento() == idEvento && i.getIdUsuario() == usuarioLogado.getId());
            if (!inscrito) throw new IllegalStateException("Usuario nao inscrito neste evento.");

            String chave = idEvento + ":" + usuarioLogado.getId();
            return crachas.computeIfAbsent(chave,
                    k -> new Cracha(usuarioLogado.getId(), idEvento, usuarioLogado.getNome(), "Participante", "Comunidade"));
        }

        public Cracha alterarCracha(int idEvento, String nomeExibicao, String acaoNoEvento, String instituicao) {
            Cracha cracha = visualizarCracha(idEvento);
            if (nomeExibicao != null && !nomeExibicao.isBlank()) cracha.setNomeExibicao(nomeExibicao);
            if (acaoNoEvento != null && !acaoNoEvento.isBlank()) cracha.setPapelOuAcao(acaoNoEvento);
            if (instituicao != null && !instituicao.isBlank()) cracha.setInstituicaoOuEmpresa(instituicao);
            return cracha;
        }

        // ---------------- PARTICIPANTES E COMUNICACAO (RF030, RF031) ----------------

        public List<Usuario> listarParticipantesEvento(int idEvento, String filtroNome, Boolean apenasPresentes) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);

            return inscricoesEvento.values().stream()
                    .filter(i -> i.isAtiva() && i.getIdEvento() == idEvento)
                    .filter(i -> apenasPresentes == null || i.isPresencaConfirmada() == apenasPresentes)
                    .map(i -> usuarios.get(i.getIdUsuario()))
                    .filter(Objects::nonNull)
                    .filter(u -> filtroNome == null || filtroNome.isBlank()
                            || u.getNome().toLowerCase().contains(filtroNome.toLowerCase()))
                    .collect(Collectors.toList());
        }

        public int enviarMensagemParticipantes(int idEvento, String assunto, String corpo) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);
            List<Usuario> destinatarios = listarParticipantesEvento(idEvento, null, null);
            for (Usuario u : destinatarios) {
                caixaMensagensNotificacoes.add("[EMAIL EVENTO '" + ev.getNome() + "' PARA " + u.getEmail()
                        + "] Assunto: " + assunto + " | Mensagem: " + corpo);
            }
            return destinatarios.size();
        }

        // ---------------- PATROCINADORES (RF025 a RF028) ----------------

        public Patrocinador inserirPatrocinadorNoEvento(int idEvento, String nome, String logo,
                                                        String telefone, String email, String descricao) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);

            Patrocinador pat = new Patrocinador(seqPatrocinador++, nome, logo, telefone, email, descricao);
            patrocinadores.put(pat.getId(), pat);
            StatusAprovacao status = (usuarioLogado.getPerfil() == PerfilUsuario.GERENTE)
                    ? StatusAprovacao.APROVADO : StatusAprovacao.PENDENTE_APROVACAO;
            patrociniosEvento.put(seqPatrocinio, new PatrocinioEvento(seqPatrocinio++, idEvento, pat.getId(), status));
            return pat;
        }

        public void aprovarPatrocinio(int idPatrocinio, boolean aprovar) {
            exigirPerfil(PerfilUsuario.GERENTE);
            PatrocinioEvento pe = patrociniosEvento.get(idPatrocinio);
            if (pe == null) throw new NoSuchElementException("Patrocinio nao encontrado.");
            pe.setStatus(aprovar ? StatusAprovacao.APROVADO : StatusAprovacao.REJEITADO);
        }

        public void alterarPatrocinador(int idPatrocinador, String novoNome, String novoEmail, String novoTel, String novaDesc) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Patrocinador pat = patrocinadores.get(idPatrocinador);
            if (pat == null) throw new NoSuchElementException("Patrocinador nao encontrado.");
            if (novoNome != null && !novoNome.isBlank()) pat.setNome(novoNome);
            if (novoEmail != null && !novoEmail.isBlank()) pat.setEmail(novoEmail);
            if (novoTel != null && !novoTel.isBlank()) pat.setTelefone(novoTel);
            if (novaDesc != null && !novaDesc.isBlank()) pat.setDescricao(novaDesc);
        }

        public void solicitarOuExecutarExclusaoPatrocinador(int idPatrocinio, String motivo) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            PatrocinioEvento pe = patrociniosEvento.get(idPatrocinio);
            if (pe == null) throw new NoSuchElementException("Patrocinio nao encontrado.");
            pe.setMotivoExclusao(motivo);
            if (usuarioLogado.getPerfil() == PerfilUsuario.GERENTE) {
                pe.setStatus(StatusAprovacao.EXCLUIDO);
            } else {
                pe.setStatus(StatusAprovacao.EXCLUSAO_PENDENTE);
                caixaMensagensNotificacoes.add("[PARA GERENTE] Solicitacao de exclusao do patrocinio #" + idPatrocinio + ". Motivo: " + motivo);
            }
        }

        public List<String> listarPatrocinadoresEvento(int idEvento, String filtroNome) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            obterEvento(idEvento);
            List<String> resultado = new ArrayList<>();
            for (PatrocinioEvento pe : patrociniosEvento.values()) {
                if (pe.getIdEvento() == idEvento && pe.getStatus() != StatusAprovacao.EXCLUIDO) {
                    Patrocinador p = patrocinadores.get(pe.getIdPatrocinador());
                    if (p != null && (filtroNome == null || filtroNome.isBlank()
                            || p.getNome().toLowerCase().contains(filtroNome.toLowerCase()))) {
                        resultado.add(String.format("Patrocinio #%d (%s) -> %s", pe.getId(), pe.getStatus(), p));
                    }
                }
            }
            return resultado;
        }

        // ---------------- FORMULARIOS (RF006 a RF010) ----------------

        public Formulario criarFormulario(int idEvento, String nome, String descricao, String banner, String tipo) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Evento ev = obterEvento(idEvento);
            validarDonoOuGerente(ev);
            Formulario f = new Formulario(seqFormulario++, idEvento, usuarioLogado.getId(), nome, descricao, banner, tipo);
            formularios.put(f.getId(), f);
            return f;
        }

        public Questao adicionarQuestaoFormulario(int idFormulario, String descricao, TipoQuestao tipo, List<String> opcoes) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Formulario f = obterFormulario(idFormulario);
            validarDonoOuGerente(obterEvento(f.getIdEvento()));
            Questao q = new Questao(seqQuestao++, descricao, tipo, opcoes);
            f.getQuestoes().put(q.getId(), q);
            return q;
        }

        public void alterarQuestaoFormulario(int idFormulario, int idQuestao, String novaDescricao) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Formulario f = obterFormulario(idFormulario);
            validarDonoOuGerente(obterEvento(f.getIdEvento()));
            Questao q = f.getQuestoes().get(idQuestao);
            if (q == null) throw new NoSuchElementException("Questao nao encontrada.");
            if (novaDescricao != null && !novaDescricao.isBlank()) q.setDescricao(novaDescricao);
        }

        public void excluirQuestaoFormulario(int idFormulario, int idQuestao) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Formulario f = obterFormulario(idFormulario);
            validarDonoOuGerente(obterEvento(f.getIdEvento()));
            if (f.getQuestoes().remove(idQuestao) == null) {
                throw new NoSuchElementException("Questao nao encontrada.");
            }
        }

        public void alterarFormulario(int idFormulario, String novoNome, String novaDesc, String novoBanner) {
            exigirPerfil(PerfilUsuario.ORGANIZADOR, PerfilUsuario.GERENTE);
            Formulario f = obterFormulario(idFormulario);
            validarDonoOuGerente(obterEvento(f.getIdEvento()));
            if (novoNome != null && !novoNome.isBlank()) f.setNome(novoNome);
            if (novaDesc != null && !novaDesc.isBlank()) f.setDescricao(novaDesc);
            if (novoBanner != null && !novoBanner.isBlank()) f.setBanner(novoBanner);
        }

        public List<Formulario> listarFormulariosDoEvento(int idEvento) {
            exigirAutenticacao();
            return formularios.values().stream()
                    .filter(f -> f.getIdEvento() == idEvento)
                    .collect(Collectors.toList());
        }

        public void responderFormulario(int idFormulario, Map<Integer, String> respostas) {
            exigirAutenticacao();
            obterFormulario(idFormulario);
            respostasFormularios.add(new RespostaFormulario(seqResposta++, usuarioLogado.getId(), idFormulario, respostas));
        }

        // ---------------- FORUM E COMENTARIOS (RF032 a RF035.1) ----------------

        public Comentario inserirComentario(Integer idEvento, String texto) {
            exigirAutenticacao();
            if (idEvento != null) obterEvento(idEvento);
            Comentario c = new Comentario(seqComentario++, usuarioLogado.getId(), idEvento, texto);
            comentarios.put(c.getId(), c);
            return c;
        }

        public void alterarComentario(int idComentario, String novoTexto) {
            exigirAutenticacao();
            Comentario c = obterComentario(idComentario);
            if (c.getIdUsuario() != usuarioLogado.getId()) {
                throw new SecurityException("Voce so pode alterar seus proprios comentarios.");
            }
            c.setTexto(novoTexto);
        }

        public void apagarComentario(int idComentario) {
            exigirAutenticacao();
            Comentario c = obterComentario(idComentario);
            if (c.getIdUsuario() != usuarioLogado.getId() && usuarioLogado.getPerfil() != PerfilUsuario.GERENTE) {
                throw new SecurityException("Apenas o autor ou o Gerente pode apagar este comentario.");
            }
            c.setRemovido(true);
        }

        public void denunciarComentario(int idComentario, String motivo) {
            exigirAutenticacao();
            Comentario c = obterComentario(idComentario);
            if (c.getIdUsuario() == usuarioLogado.getId()) {
                throw new IllegalArgumentException("Voce nao pode denunciar o proprio comentario.");
            }
            c.denunciar(motivo);
        }

        public void confirmarDenunciaComentario(int idComentario) {
            exigirPerfil(PerfilUsuario.GERENTE);
            Comentario c = obterComentario(idComentario);
            if (!c.isDenunciado()) throw new IllegalStateException("Este comentario nao possui denuncia pendente.");
            c.setRemovido(true);
        }

        public List<Comentario> listarComentariosAtivos(Integer idEvento) {
            exigirAutenticacao();
            return comentarios.values().stream()
                    .filter(c -> !c.isRemovido())
                    .filter(c -> Objects.equals(c.getIdEvento(), idEvento))
                    .collect(Collectors.toList());
        }

        public List<Comentario> listarComentariosDenunciados() {
            exigirPerfil(PerfilUsuario.GERENTE);
            return comentarios.values().stream()
                    .filter(c -> !c.isRemovido() && c.isDenunciado())
                    .collect(Collectors.toList());
        }

        public List<String> getNotificacoes() {
            return Collections.unmodifiableList(caixaMensagensNotificacoes);
        }

        // ---------------- HELPERS INTERNOS ----------------

        public Evento obterEvento(int idEvento) {
            Evento ev = eventos.get(idEvento);
            if (ev == null || ev.getStatus() == StatusAprovacao.EXCLUIDO) {
                throw new NoSuchElementException("Evento nao encontrado.");
            }
            return ev;
        }

        private SalaTematica obterSala(int idSala) {
            SalaTematica s = salas.get(idSala);
            if (s == null || s.getStatus() == StatusAprovacao.EXCLUIDO) {
                throw new NoSuchElementException("Sala tematica nao encontrada.");
            }
            return s;
        }

        private Formulario obterFormulario(int idFormulario) {
            Formulario f = formularios.get(idFormulario);
            if (f == null) throw new NoSuchElementException("Formulario nao encontrado.");
            return f;
        }

        private Comentario obterComentario(int idComentario) {
            Comentario c = comentarios.get(idComentario);
            if (c == null || c.isRemovido()) throw new NoSuchElementException("Comentario nao encontrado.");
            return c;
        }

        private void validarDonoOuGerente(Evento ev) {
            if (usuarioLogado.getPerfil() != PerfilUsuario.GERENTE && ev.getIdOrganizador() != usuarioLogado.getId()) {
                throw new SecurityException("Apenas o organizador responsavel ou o Gerente pode gerenciar este evento.");
            }
        }
    }

    // =========================================================================
    // INTERFACE DE TERMINAL (CLI INTERATIVA)
    // =========================================================================

    private static final Scanner scanner = new Scanner(System.in);
    private static final SigEventoService service = new SigEventoService();
    private static final DateTimeFormatter FMT_DATA = DateTimeFormatter.ofPattern("dd/MM/yyyy");
    private static final DateTimeFormatter FMT_DATA_HORA = DateTimeFormatter.ofPattern("dd/MM/yyyy HH:mm");

    public static void main(String[] args) {
        System.out.println("============================================================");
        System.out.println("       SIGEVENTO - SISTEMA DE GERENCIAMENTO DE EVENTOS      ");
        System.out.println("============================================================");
        System.out.println("Contas de teste pre-cadastradas (senha padrao: 123456):");
        System.out.println(" - Gerente     : gerente@sigevento.br");
        System.out.println(" - Organizador : organizador@sigevento.br");
        System.out.println(" - Participante: participante@sigevento.br");

        while (true) {
            try {
                if (service.getUsuarioLogado() == null) {
                    menuNaoAutenticado();
                } else {
                    menuPrincipal();
                }
            } catch (Exception e) {
                System.out.println("[ERRO] " + e.getMessage());
            }
        }
    }

    private static void menuNaoAutenticado() {
        System.out.println("--- ACESSO AO SISTEMA ---");
        System.out.println("1. Entrar (Login)");
        System.out.println("2. Cadastrar novo usuario (RF001)");
        System.out.println("0. Sair");
        int op = lerInt("Escolha: ");

        switch (op) {
            case 1 -> {
                String email = lerTexto("E-mail: ");
                String senha = lerTexto("Senha: ");
                if (service.login(email, senha)) {
                    Usuario u = service.getUsuarioLogado();
                    System.out.println("Bem-vindo(a), " + u.getNome() + " [" + u.getPerfil().getDescricao() + "]!");
                } else {
                    System.out.println("Credenciais invalidas ou conta inativa.");
                }
            }
            case 2 -> fluxocadastrarUsuario();
            case 0 -> {
                System.out.println("Encerrando SigEvento...");
                System.exit(0);
            }
            default -> System.out.println("Opcao invalida.");
        }
    }

    private static void menuPrincipal() {
        Usuario u = service.getUsuarioLogado();
        System.out.println("============================================================");
        System.out.println("Logado como: " + u.getNome() + " | Perfil: " + u.getPerfil().getDescricao());
        System.out.println("============================================================");
        System.out.println("1. Modulo de Usuarios (Perfil, Busca, Edicao, Exclusao)");
        System.out.println("2. Modulo de Eventos, Locais e Salas Tematicas");
        System.out.println("3. Inscricoes, Presencas, Contestacoes, Certificado e Cracha");
        System.out.println("4. Formularios, Patrocinadores, Comunicacao e Forum");
        if (u.getPerfil() == PerfilUsuario.GERENTE) {
            System.out.println("5. Painel Administrativo do Gerente (Aprovacoes e Moderacao)");
        }
        System.out.println("9. Ver Log de Notificacoes / E-mails Enviados");
        System.out.println("0. Logout");

        int op = lerInt("Escolha um modulo: ");
        switch (op) {
            case 1 -> submenuUsuarios();
            case 2 -> submenuEventosESalas();
            case 3 -> submenuInscricoesEPresencas();
            case 4 -> submenuFormulariosPatrocinadoresForum();
            case 5 -> {
                if (u.getPerfil() == PerfilUsuario.GERENTE) submenuGerente();
                else System.out.println("Opcao invalida.");
            }
            case 9 -> {
                System.out.println("--- LOG DE NOTIFICACOES / E-MAILS ---");
                List<String> msgs = service.getNotificacoes();
                if (msgs.isEmpty()) System.out.println("Nenhuma notificacao registrada.");
                else msgs.forEach(System.out::println);
            }
            case 0 -> {
                service.logout();
                System.out.println("Sessao encerrada.");
            }
            default -> System.out.println("Opcao invalida.");
        }
    }

    // ---------------- SUBMENUS ----------------

    private static void submenuUsuarios() {
        Usuario logado = service.getUsuarioLogado();
        System.out.println("--- MODULO DE USUARIOS ---");
        System.out.println("1. Visualizar meus dados (RF003)");
        System.out.println("2. Alterar meus dados (RF004)");
        System.out.println("3. Excluir minha conta (RF005)");
        if (logado.getPerfil() != PerfilUsuario.PARTICIPANTE) {
            System.out.println("4. Buscar usuarios por filtros (RF002)");
            System.out.println("5. Visualizar usuario especifico por ID (RF003.1 / RF003.2)");
        }
        if (logado.getPerfil() == PerfilUsuario.GERENTE) {
            System.out.println("6. Alterar outro usuario por ID (RF004.1)");
            System.out.println("7. Excluir conta de outro usuario por ID (RF005.1)");
        }
        System.out.println("0. Voltar");

        int op = lerInt("Escolha: ");
        switch (op) {
            case 1 -> System.out.println(logado.detalhesCompletos());
            case 2 -> {
                String nome = lerTexto("Novo nome (Enter para manter): ");
                String tel = lerTexto("Novo telefone (Enter para manter): ");
                String gen = lerTexto("Novo genero (Enter para manter): ");
                String senha = lerTexto("Nova senha (Enter para manter): ");
                service.alterarUsuario(logado.getId(), nome, tel, gen, senha);
                System.out.println("Dados atualizados com sucesso.");
            }
            case 3 -> {
                String conf = lerTexto("Tem certeza que deseja excluir sua conta? (S/N): ");
                if (conf.equalsIgnoreCase("S")) {
                    service.excluirConta(logado.getId());
                    System.out.println("Conta excluida.");
                }
            }
            case 4 -> {
                String nome = lerTexto("Filtro Nome (ou Enter): ");
                String idadeStr = lerTexto("Filtro Idade (ou Enter): ");
                Integer idade = idadeStr.isBlank() ? null : Integer.parseInt(idadeStr);
                String gen = lerTexto("Filtro Genero (ou Enter): ");
                String cpf = lerTexto("Filtro CPF (ou Enter): ");
                String rg = lerTexto("Filtro RG (ou Enter): ");
                List<Usuario> lista = service.buscarUsuarios(nome, idade, gen, cpf, rg);
                if (lista.isEmpty()) System.out.println("Nenhum usuario encontrado.");
                else lista.forEach(u -> System.out.println(u.resumoSeguro()));
            }
            case 5 -> {
                int id = lerInt("ID do usuario: ");
                System.out.println(service.visualizarUsuarioEspecifico(id).detalhesCompletos());
            }
            case 6 -> {
                int id = lerInt("ID do usuario alvo: ");
                String nome = lerTexto("Novo nome (ou Enter): ");
                String tel = lerTexto("Novo telefone (ou Enter): ");
                String gen = lerTexto("Novo genero (ou Enter): ");
                String senha = lerTexto("Nova senha (ou Enter): ");
                service.alterarUsuario(id, nome, tel, gen, senha);
                System.out.println("Usuario atualizado.");
            }
            case 7 -> {
                int id = lerInt("ID do usuario para excluir: ");
                service.excluirConta(id);
                System.out.println("Conta excluida pelo Gerente.");
            }
        }
    }

    private static void submenuEventosESalas() {
        Usuario logado = service.getUsuarioLogado();
        System.out.println("--- MODULO DE EVENTOS, LOCAIS E SALAS ---");
        System.out.println("1. Listar eventos / agenda (RF016, RF029)");
        System.out.println("2. Listar salas tematicas de um evento (RF016)");
        System.out.println("3. Listar locais cadastrados");
        if (logado.getPerfil() != PerfilUsuario.PARTICIPANTE) {
            System.out.println("4. Cadastrar local (RF036)");
            System.out.println("5. Alterar local (RF037)");
            System.out.println("6. Criar evento (RF011)");
            System.out.println("7. Alterar evento (RF012)");
            System.out.println("8. Solicitar/Executar exclusao de evento (RF013)");
            System.out.println("9. Convidar participante para evento privado (RF015)");
            System.out.println("10. Inserir sala tematica em evento (RF017)");
            System.out.println("11. Alterar sala tematica (RF018)");
            System.out.println("12. Solicitar/Executar exclusao de sala tematica (RF019)");
        }
        System.out.println("0. Voltar");

        int op = lerInt("Escolha: ");
        switch (op) {
            case 1 -> {
                String dataStr = lerTexto("Filtrar por data dd/MM/yyyy (Enter para todos): ");
                LocalDate data = dataStr.isBlank() ? null : LocalDate.parse(dataStr, FMT_DATA);
                String localStr = lerTexto("Filtrar por ID do Local (Enter para todos): ");
                Integer idLocal = localStr.isBlank() ? null : Integer.parseInt(localStr);
                List<Evento> evs = service.listarEventosVisiveis(data, idLocal);
                if (evs.isEmpty()) System.out.println("Nenhum evento encontrado.");
                else evs.forEach(System.out::println);
            }
            case 2 -> {
                int idEv = lerInt("ID do evento: ");
                List<SalaTematica> lista = service.listarSalasDoEvento(idEv);
                if (lista.isEmpty()) System.out.println("Nenhuma sala cadastrada neste evento.");
                else lista.forEach(System.out::println);
            }
            case 3 -> service.listarLocais().forEach(System.out::println);
            case 4 -> {
                LocalEvento l = service.inserirLocal(
                        lerTexto("Nome do local: "), lerTexto("Rua: "), lerTexto("Numero: "),
                        lerTexto("Cidade: "), lerTexto("Estado (UF): "), lerTexto("CEP: "), lerTexto("Referencia: "));
                System.out.println("Local criado: " + l);
            }
            case 5 -> {
                int idLocal = lerInt("ID do local: ");
                service.alterarLocal(idLocal, lerTexto("Novo nome (ou Enter): "), lerTexto("Nova rua (ou Enter): "),
                        lerTexto("Novo numero (ou Enter): "), lerTexto("Nova cidade (ou Enter): "),
                        lerTexto("Novo estado (ou Enter): "), lerTexto("Novo CEP (ou Enter): "),
                        lerTexto("Nova referencia (ou Enter): "));
                System.out.println("Local atualizado.");
            }
            case 6 -> {
                String nome = lerTexto("Nome do evento: ");
                String desc = lerTexto("Descricao: ");
                LocalDateTime ini = lerDataHora("Data/hora inicio (dd/MM/yyyy HH:mm): ");
                LocalDateTime fim = lerDataHora("Data/hora fim (dd/MM/yyyy HH:mm): ");
                int min = lerInt("Quantidade minima de inscritos: ");
                int max = lerInt("Quantidade maxima de inscritos: ");
                int horas = lerInt("Carga horaria (horas): ");
                int idLocal = lerInt("ID do local: ");
                String url = lerTexto("Endereco eletronico (URL): ");
                String imgs = lerTexto("Imagens do evento: ");
                String logo = lerTexto("Logo do evento: ");
                int t = lerInt("Tipo (1 - PUBLICO, 2 - PRIVADO): ");
                TipoEvento tipo = (t == 2) ? TipoEvento.PRIVADO : TipoEvento.PUBLICO;
                Evento ev = service.inserirEvento(nome, desc, ini, fim, min, max, horas, idLocal, url, imgs, logo, tipo);
                System.out.println("Evento registrado: " + ev);
            }
            case 7 -> {
                int idEv = lerInt("ID do evento: ");
                String nome = lerTexto("Novo nome (ou Enter): ");
                String desc = lerTexto("Nova descricao (ou Enter): ");
                String hStr = lerTexto("Nova carga horaria (ou Enter): ");
                String mStr = lerTexto("Nova capacidade maxima (ou Enter): ");
                service.alterarEvento(idEv, nome, desc,
                        hStr.isBlank() ? null : Integer.parseInt(hStr),
                        mStr.isBlank() ? null : Integer.parseInt(mStr));
                System.out.println("Evento atualizado.");
            }
            case 8 -> {
                int idEv = lerInt("ID do evento para exclusao: ");
                String motivo = lerTexto("Motivo da exclusao: ");
                service.solicitarOuExecutarExclusaoEvento(idEv, motivo);
                System.out.println("Solicitacao/exclusao processada.");
            }
            case 9 -> {
                int idEv = lerInt("ID do evento privado: ");
                String email = lerTexto("E-mail do participante convidado: ");
                service.convidarParticipanteEventoPrivado(idEv, email);
                System.out.println("Convite registrado.");
            }
            case 10 -> {
                int idEv = lerInt("ID do evento: ");
                String nome = lerTexto("Nome da sala: ");
                LocalDateTime ini = lerDataHora("Inicio (dd/MM/yyyy HH:mm): ");
                LocalDateTime fim = lerDataHora("Fim (dd/MM/yyyy HH:mm): ");
                int min = lerInt("Vagas minimas: ");
                int max = lerInt("Vagas maximas: ");
                int idLocal = lerInt("ID do local: ");
                String url = lerTexto("URL da sala: ");
                String img = lerTexto("Imagem da sala: ");
                String logo = lerTexto("Logo da sala: ");
                String palestrante = lerTexto("Palestrante: ");
                String arts = lerTexto("Artigos (separados por virgula): ");
                List<String> listaArts = arts.isBlank() ? List.of() : Arrays.asList(arts.split("\s*,\s*"));
                SalaTematica s = service.inserirSalaTematica(idEv, nome, ini, fim, min, max, idLocal, url, img, logo, palestrante, listaArts);
                System.out.println("Sala criada: " + s);
            }
            case 11 -> {
                int idSala = lerInt("ID da sala: ");
                service.alterarSalaTematica(idSala,
                        lerTexto("Novo nome (ou Enter): "),
                        lerTexto("Novo palestrante (ou Enter): "),
                        lerTexto("Adicionar artigo (ou Enter): "));
                System.out.println("Sala atualizada.");
            }
            case 12 -> {
                int idSala = lerInt("ID da sala para exclusao: ");
                String motivo = lerTexto("Motivo: ");
                service.solicitarOuExecutarExclusaoSala(idSala, motivo);
                System.out.println("Solicitacao/exclusao da sala processada.");
            }
        }
    }

    private static void submenuInscricoesEPresencas() {
        Usuario logado = service.getUsuarioLogado();
        System.out.println("--- INSCRICOES, PRESENCAS, CERTIFICADOS E CRACHAS ---");
        System.out.println("1. Realizar inscricao em evento (RF020)");
        System.out.println("2. Cancelar inscricao em evento (RF021)");
        System.out.println("3. Inscrever-se em sala tematica");
        System.out.println("4. Visualizar meu cracha (RF039)");
        System.out.println("5. Alterar informacoes do meu cracha (RF039.1)");
        System.out.println("6. Gerar certificado do evento (RF038)");
        if (logado.getPerfil() == PerfilUsuario.PARTICIPANTE) {
            System.out.println("7. Contestar ausencia / presenca nao marcada (RF024)");
        } else {
            System.out.println("8. Marcar presenca de participante no evento (RF022)");
            System.out.println("9. Marcar presenca de participante em sala tematica (RF022)");
            System.out.println("10. Configurar regra de presenca automatica via salas (RF023)");
            System.out.println("11. Listar e julgar contestacoes de presenca (RF024)");
        }
        if (logado.getPerfil() == PerfilUsuario.GERENTE) {
            System.out.println("12. Adicionar inscricao de usuario em evento (RF020.1)");
        }
        System.out.println("0. Voltar");

        int op = lerInt("Escolha: ");
        switch (op) {
            case 1 -> {
                int idEv = lerInt("ID do evento: ");
                String tipo = lerTexto("Papel no evento (ex: Ouvinte, Palestrante, Monitor): ");
                service.realizarInscricaoPropria(idEv, tipo);
                System.out.println("Inscricao realizada com sucesso!");
            }
            case 2 -> {
                int idEv = lerInt("ID do evento: ");
                service.cancelarInscricao(idEv);
                System.out.println("Inscricao cancelada.");
            }
            case 3 -> {
                int idSala = lerInt("ID da sala tematica: ");
                service.inscreverEmSala(idSala);
                System.out.println("Inscricao na sala realizada.");
            }
            case 4 -> {
                int idEv = lerInt("ID do evento: ");
                Evento ev = service.obterEvento(idEv);
                Cracha c = service.visualizarCracha(idEv);
                System.out.println(c.renderizar(ev.getNome()));
            }
            case 5 -> {
                int idEv = lerInt("ID do evento: ");
                Evento ev = service.obterEvento(idEv);
                Cracha c = service.alterarCracha(idEv,
                        lerTexto("Nome exibicao no cracha (ou Enter): "),
                        lerTexto("Acao/Funcao no evento (ou Enter): "),
                        lerTexto("Instituicao/Empresa (ou Enter): "));
                System.out.println(c.renderizar(ev.getNome()));
            }
            case 6 -> {
                int idEv = lerInt("ID do evento: ");
                Certificado cert = service.gerarCertificado(idEv);
                System.out.println(cert.renderizar());
            }
            case 7 -> {
                int idEv = lerInt("ID do evento: ");
                String salaStr = lerTexto("ID da sala (ou Enter se for evento principal): ");
                Integer idSala = salaStr.isBlank() ? null : Integer.parseInt(salaStr);
                String texto = lerTexto("Justificativa da contestacao: ");
                String img = lerTexto("Caminho/nome da imagem comprobatória: ");
                ContestacaoPresenca c = service.contestarPresenca(idEv, idSala, texto, img);
                System.out.println("Contestacao enviada: " + c);
            }
            case 8 -> {
                int idEv = lerInt("ID do evento: ");
                int idPart = lerInt("ID do participante: ");
                service.marcarPresencaEvento(idEv, idPart);
                System.out.println("Presenca no evento marcada.");
            }
            case 9 -> {
                int idSala = lerInt("ID da sala: ");
                int idPart = lerInt("ID do participante: ");
                service.marcarPresencaSala(idSala, idPart);
                System.out.println("Presenca na sala marcada (regra automatica verificada).");
            }
            case 10 -> {
                int idEv = lerInt("ID do evento: ");
                int minSalas = lerInt("Numero minimo de presencas em salas para garantir presenca no evento: ");
                service.configurarPresencaAutomatica(idEv, minSalas);
                System.out.println("Regra configurada.");
            }
            case 11 -> {
                int idEv = lerInt("ID do evento: ");
                List<ContestacaoPresenca> lista = service.listarContestacoesDoEvento(idEv);
                if (lista.isEmpty()) {
                    System.out.println("Nenhuma contestacao para este evento.");
                } else {
                    lista.forEach(System.out::println);
                    String resp = lerTexto("Deseja julgar alguma contestacao agora? (S/N): ");
                    if (resp.equalsIgnoreCase("S")) {
                        int idC = lerInt("ID da contestacao: ");
                        boolean deferir = lerInt("1 - Deferir (confirmar presenca) | 2 - Indeferir: ") == 1;
                        String obs = lerTexto("Parecer do organizador: ");
                        service.analisarContestacao(idC, deferir, obs);
                        System.out.println("Contestacao analisada.");
                    }
                }
            }
            case 12 -> {
                int idUser = lerInt("ID do usuario a inscrever: ");
                int idEv = lerInt("ID do evento: ");
                String papel = lerTexto("Tipo de participacao: ");
                service.adicionarInscricaoPeloGerente(idUser, idEv, papel);
                System.out.println("Inscricao adicionada pelo Gerente.");
            }
        }
    }

    private static void submenuFormulariosPatrocinadoresForum() {
        Usuario logado = service.getUsuarioLogado();
        System.out.println("--- FORMULARIOS, PATROCINADORES, COMUNICACAO E FORUM ---");
        System.out.println("1. Visualizar e responder formularios de um evento (RF010)");
        System.out.println("2. Ver comentarios do forum / feed (RF032)");
        System.out.println("3. Inserir comentario no forum (RF032)");
        System.out.println("4. Alterar meu comentario (RF033)");
        System.out.println("5. Apagar comentario (RF034 / RF034.1)");
        System.out.println("6. Denunciar comentario (RF035)");
        if (logado.getPerfil() != PerfilUsuario.PARTICIPANTE) {
            System.out.println("7. Criar formulario / gerenciar perguntas (RF006 - RF009)");
            System.out.println("8. Gerenciar patrocinadores do evento (RF025 - RF028)");
            System.out.println("9. Listar participantes do evento com filtros (RF030)");
            System.out.println("10. Enviar mensagem/e-mail aos participantes (RF031)");
        }
        System.out.println("0. Voltar");

        int op = lerInt("Escolha: ");
        switch (op) {
            case 1 -> {
                int idEv = lerInt("ID do evento: ");
                List<Formulario> forms = service.listarFormulariosDoEvento(idEv);
                if (forms.isEmpty()) {
                    System.out.println("Nenhum formulario disponivel.");
                } else {
                    for (Formulario f : forms) {
                        System.out.printf("Form #%d: %s (%s) - %s [Banner: %s]%n",
                                f.getId(), f.getNome(), f.getTipoFormulario(), f.getDescricao(), f.getBanner());
                        f.getQuestoes().values().forEach(q ->
                                System.out.printf("   Q#%d [%s]: %s %s%n", q.getId(), q.getTipo(), q.getDescricao(), q.getOpcoes()));
                    }
                    if (lerTexto("Deseja preencher algum formulario? (S/N): ").equalsIgnoreCase("S")) {
                        int idF = lerInt("ID do formulario: ");
                        Formulario escolhido = forms.stream().filter(f -> f.getId() == idF).findFirst().orElseThrow();
                        Map<Integer, String> resps = new LinkedHashMap<>();
                        for (Questao q : escolhido.getQuestoes().values()) {
                            resps.put(q.getId(), lerTexto("Resposta para '" + q.getDescricao() + "': "));
                        }
                        service.responderFormulario(idF, resps);
                        System.out.println("Respostas enviadas!");
                    }
                }
            }
            case 2 -> {
                String evStr = lerTexto("ID do evento (Enter para feed geral da plataforma): ");
                Integer idEv = evStr.isBlank() ? null : Integer.parseInt(evStr);
                List<Comentario> lista = service.listarComentariosAtivos(idEv);
                if (lista.isEmpty()) System.out.println("Nenhum comentario publicado.");
                else lista.forEach(c -> System.out.printf("[Comentario #%d] Usuario ID:%d | Likes:%d | %s%n",
                        c.getId(), c.getIdUsuario(), c.getLikes(), c.getTexto()));
            }
            case 3 -> {
                String evStr = lerTexto("ID do evento (Enter para feed geral): ");
                Integer idEv = evStr.isBlank() ? null : Integer.parseInt(evStr);
                String txt = lerTexto("Comentario: ");
                service.inserirComentario(idEv, txt);
                System.out.println("Comentario publicado.");
            }
            case 4 -> {
                int idC = lerInt("ID do seu comentario: ");
                String txt = lerTexto("Novo texto: ");
                service.alterarComentario(idC, txt);
                System.out.println("Comentario alterado.");
            }
            case 5 -> {
                int idC = lerInt("ID do comentario para apagar: ");
                service.apagarComentario(idC);
                System.out.println("Comentario removido.");
            }
            case 6 -> {
                int idC = lerInt("ID do comentario para denunciar: ");
                String motivo = lerTexto("Motivo da denuncia: ");
                service.denunciarComentario(idC, motivo);
                System.out.println("Denuncia registrada para analise do Gerente.");
            }
            case 7 -> gerenciarFormulariosCLI();
            case 8 -> gerenciarPatrocinadoresCLI();
            case 9 -> {
                int idEv = lerInt("ID do evento: ");
                String nome = lerTexto("Filtro por nome (Enter para todos): ");
                String presStr = lerTexto("Filtrar presenca (S = presentes, N = ausentes, Enter = todos): ");
                Boolean pres = presStr.isBlank() ? null : presStr.equalsIgnoreCase("S");
                List<Usuario> parts = service.listarParticipantesEvento(idEv, nome, pres);
                if (parts.isEmpty()) System.out.println("Nenhum participante encontrado.");
                else parts.forEach(u -> System.out.println(u.resumoSeguro()));
            }
            case 10 -> {
                int idEv = lerInt("ID do evento: ");
                String assunto = lerTexto("Assunto do e-mail: ");
                String msg = lerTexto("Mensagem: ");
                int enviados = service.enviarMensagemParticipantes(idEv, assunto, msg);
                System.out.println("Comunicado enviado para " + enviados + " participante(s).");
            }
        }
    }

    private static void gerenciarFormulariosCLI() {
        System.out.println("1. Criar formulario | 2. Adicionar pergunta | 3. Alterar pergunta | 4. Excluir pergunta | 5. Alterar formulario");
        int op = lerInt("Escolha: ");
        switch (op) {
            case 1 -> {
                int idEv = lerInt("ID do evento: ");
                Formulario f = service.criarFormulario(idEv, lerTexto("Nome: "), lerTexto("Descricao: "),
                        lerTexto("Banner: "), lerTexto("Tipo (INSCRICAO/AVALIACAO): "));
                System.out.println("Formulario criado com ID: " + f.getId());
            }
            case 2 -> {
                int idF = lerInt("ID do formulario: ");
                String desc = lerTexto("Enunciado da pergunta: ");
                int t = lerInt("Tipo (1-ABERTA, 2-MULTIPLA_ESCOLHA, 3-ESCALA): ");
                TipoQuestao tq = (t == 2) ? TipoQuestao.MULTIPLA_ESCOLHA : (t == 3 ? TipoQuestao.ESCALA : TipoQuestao.ABERTA);
                List<String> opcoes = List.of();
                if (tq != TipoQuestao.ABERTA) {
                    opcoes = Arrays.asList(lerTexto("Opcoes separadas por virgula: ").split("\s*,\s*"));
                }
                Questao q = service.adicionarQuestaoFormulario(idF, desc, tq, opcoes);
                System.out.println("Pergunta adicionada com ID: " + q.getId());
            }
            case 3 -> {
                int idF = lerInt("ID do formulario: ");
                int idQ = lerInt("ID da pergunta: ");
                service.alterarQuestaoFormulario(idF, idQ, lerTexto("Novo enunciado: "));
                System.out.println("Pergunta alterada.");
            }
            case 4 -> {
                int idF = lerInt("ID do formulario: ");
                int idQ = lerInt("ID da pergunta: ");
                service.excluirQuestaoFormulario(idF, idQ);
                System.out.println("Pergunta excluida.");
            }
            case 5 -> {
                int idF = lerInt("ID do formulario: ");
                service.alterarFormulario(idF, lerTexto("Novo nome (ou Enter): "),
                        lerTexto("Nova descricao (ou Enter): "), lerTexto("Novo banner (ou Enter): "));
                System.out.println("Formulario atualizado.");
            }
        }
    }

    private static void gerenciarPatrocinadoresCLI() {
        System.out.println("1. Inserir patrocinador no evento | 2. Listar patrocinadores | 3. Alterar patrocinador | 4. Solicitar/Excluir patrocinio");
        int op = lerInt("Escolha: ");
        switch (op) {
            case 1 -> {
                int idEv = lerInt("ID do evento: ");
                Patrocinador p = service.inserirPatrocinadorNoEvento(idEv, lerTexto("Nome: "), lerTexto("Logo: "),
                        lerTexto("Telefone: "), lerTexto("E-mail: "), lerTexto("Descricao: "));
                System.out.println("Patrocinador registrado: " + p);
            }
            case 2 -> {
                int idEv = lerInt("ID do evento: ");
                String filtro = lerTexto("Filtrar por nome (Enter para todos): ");
                service.listarPatrocinadoresEvento(idEv, filtro).forEach(System.out::println);
            }
            case 3 -> {
                int idPat = lerInt("ID do patrocinador: ");
                service.alterarPatrocinador(idPat, lerTexto("Novo nome (ou Enter): "), lerTexto("Novo email (ou Enter): "),
                        lerTexto("Novo tel (ou Enter): "), lerTexto("Nova desc (ou Enter): "));
                System.out.println("Patrocinador atualizado.");
            }
            case 4 -> {
                int idPatrocinio = lerInt("ID do vinculo de patrocinio: ");
                service.solicitarOuExecutarExclusaoPatrocinador(idPatrocinio, lerTexto("Motivo: "));
                System.out.println("Solicitacao/exclusao processada.");
            }
        }
    }

    private static void submenuGerente() {
        System.out.println("--- PAINEL ADMINISTRATIVO DO GERENTE ---");
        System.out.println("1. Aprovar ou rejeitar evento pendente");
        System.out.println("2. Aprovar exclusao de evento pendente (RF013)");
        System.out.println("3. Aprovar exclusao de sala tematica pendente (RF019)");
        System.out.println("4. Aprovar ou rejeitar patrocinio pendente (RF025)");
        System.out.println("5. Listar e confirmar denuncias de comentarios (RF035.1)");
        System.out.println("0. Voltar");

        int op = lerInt("Escolha: ");
        switch (op) {
            case 1 -> {
                int idEv = lerInt("ID do evento: ");
                boolean aprovar = lerInt("1 - Aprovar | 2 - Rejeitar: ") == 1;
                service.aprovarOuRejeitarEvento(idEv, aprovar);
                System.out.println("Status do evento atualizado.");
            }
            case 2 -> {
                int idEv = lerInt("ID do evento com exclusao pendente: ");
                service.aprovarExclusaoEvento(idEv);
                System.out.println("Exclusao aprovada e inscritos notificados.");
            }
            case 3 -> {
                int idSala = lerInt("ID da sala com exclusao pendente: ");
                service.aprovarExclusaoSala(idSala);
                System.out.println("Exclusao da sala aprovada e inscritos notificados.");
            }
            case 4 -> {
                int idPat = lerInt("ID do patrocinio: ");
                boolean aprovar = lerInt("1 - Aprovar | 2 - Rejeitar: ") == 1;
                service.aprovarPatrocinio(idPat, aprovar);
                System.out.println("Patrocinio atualizado.");
            }
            case 5 -> {
                List<Comentario> den = service.listarComentariosDenunciados();
                if (den.isEmpty()) {
                    System.out.println("Nenhuma denuncia pendente.");
                } else {
                    den.forEach(c -> System.out.printf("[Comentario #%d] Autor ID:%d | Motivo: %s | Texto: %s%n",
                            c.getId(), c.getIdUsuario(), c.getMotivoDenuncia(), c.getTexto()));
                    if (lerTexto("Confirmar denuncia e apagar algum comentario? (S/N): ").equalsIgnoreCase("S")) {
                        int idC = lerInt("ID do comentario: ");
                        service.confirmarDenunciaComentario(idC);
                        System.out.println("Denuncia confirmada e comentario apagado.");
                    }
                }
            }
        }
    }

    private static void fluxocadastrarUsuario() {
        System.out.println("--- CADASTRO DE USUARIO (RF001) ---");
        String cpf = lerTexto("CPF: ");
        String rg = lerTexto("RG: ");
        String nome = lerTexto("Nome completo: ");
        String genero = lerTexto("Genero: ");
        LocalDate nasc = lerData("Data de nascimento (dd/MM/yyyy): ");
        String email = lerTexto("E-mail: ");
        String tel = lerTexto("Telefone: ");
        String senha = lerTexto("Senha: ");
        int p = lerInt("Perfil (1 - Participante, 2 - Organizador, 3 - Gerente): ");
        PerfilUsuario perfil = switch (p) {
            case 2 -> PerfilUsuario.ORGANIZADOR;
            case 3 -> PerfilUsuario.GERENTE;
            default -> PerfilUsuario.PARTICIPANTE;
        };
        Usuario u = service.cadastrarUsuario(cpf, rg, nome, genero, nasc, email, tel, senha, perfil);
        System.out.println("Usuario cadastrado com sucesso! ID: " + u.getId());
    }

    // ---------------- UTILITARIOS DE LEITURA CLI ----------------

    private static String lerTexto(String prompt) {
        System.out.print(prompt);
        return scanner.nextLine().trim();
    }

    private static int lerInt(String prompt) {
        while (true) {
            System.out.print(prompt);
            String linha = scanner.nextLine().trim();
            try {
                return Integer.parseInt(linha);
            } catch (NumberFormatException e) {
                System.out.println("Digite um numero inteiro valido.");
            }
        }
    }

    private static LocalDate lerData(String prompt) {
        while (true) {
            System.out.print(prompt);
            String linha = scanner.nextLine().trim();
            try {
                return LocalDate.parse(linha, FMT_DATA);
            } catch (DateTimeParseException e) {
                System.out.println("Formato invalido. Use dd/MM/yyyy.");
            }
        }
    }

    private static LocalDateTime lerDataHora(String prompt) {
        while (true) {
            System.out.print(prompt);
            String linha = scanner.nextLine().trim();
            try {
                return LocalDateTime.parse(linha, FMT_DATA_HORA);
            } catch (DateTimeParseException e) {
                System.out.println("Formato invalido. Use dd/MM/yyyy HH:mm.");
            }
        }
    }
}
