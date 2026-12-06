/* -*- Mode: C; tab-width: 2; indent-tabs-mode: nil; c-basic-offset: 2 -*- */
/*
 * gtlsserverconnection-openssl.c
 *
 * Copyright (C) 2015 NICE s.r.l.
 *
 * This file is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This file is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 *
 * You should have received a copy of the GNU Lesser General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 *
 * In addition, when the library is used with OpenSSL, a special
 * exception applies. Refer to the LICENSE_EXCEPTION file for details.
 *
 * Authors: Ignacio Casal Quinteiro
 */

#include "config.h"
#include "glib.h"
#include "gtlsserverconnection-openssl.h"
#include "gtlscertificate-openssl.h"
#include "gtlslog.h"

#include <string.h>

#include "openssl-include.h"
#include <openssl/hmac.h>
#include <openssl/rand.h>
#include <glib/gi18n-lib.h>

#define SESSION_ID_CONTEXT "glib-networking"

/* Much shorter than the OpenSSL default of two hours, to limit how long a
 * ticket stays valid.
 */
#define TICKET_LIFETIME_SECONDS (30 * 60)

/* A key name, an HMAC-SHA256 key and an AES-256 key. */
#define TICKET_KEYS_LENGTH (16 + 32 + 32)

#define TICKET_MASTER_KEY_LENGTH 64

struct _GTlsServerConnectionOpenssl
{
  GTlsConnectionOpenssl parent_instance;

  GTlsAuthenticationMode authentication_mode;
  SSL_SESSION *session;
  SSL *ssl;
  SSL_CTX *ssl_ctx;
};

enum
{
  PROP_0,
  PROP_AUTHENTICATION_MODE
};

static void g_tls_server_connection_openssl_initable_interface_init (GInitableIface  *iface);

static void g_tls_server_connection_openssl_server_connection_interface_init (GTlsServerConnectionInterface *iface);

static GInitableIface *g_tls_server_connection_openssl_parent_initable_iface;

G_DEFINE_FINAL_TYPE_WITH_CODE (GTlsServerConnectionOpenssl, g_tls_server_connection_openssl, G_TYPE_TLS_CONNECTION_OPENSSL,
                               G_IMPLEMENT_INTERFACE (G_TYPE_INITABLE,
                                                      g_tls_server_connection_openssl_initable_interface_init)
                               G_IMPLEMENT_INTERFACE (G_TYPE_TLS_SERVER_CONNECTION,
                                                      g_tls_server_connection_openssl_server_connection_interface_init)
                               G_IMPLEMENT_INTERFACE (G_TYPE_DTLS_SERVER_CONNECTION,
                                                      NULL));

static void
g_tls_server_connection_openssl_finalize (GObject *object)
{
  GTlsServerConnectionOpenssl *openssl = G_TLS_SERVER_CONNECTION_OPENSSL (object);

  SSL_free (openssl->ssl);
  SSL_CTX_free (openssl->ssl_ctx);
  SSL_SESSION_free (openssl->session);

  G_OBJECT_CLASS (g_tls_server_connection_openssl_parent_class)->finalize (object);
}

static void
g_tls_server_connection_openssl_get_property (GObject    *object,
                                              guint       prop_id,
                                              GValue     *value,
                                              GParamSpec *pspec)
{
  GTlsServerConnectionOpenssl *openssl = G_TLS_SERVER_CONNECTION_OPENSSL (object);

  switch (prop_id)
    {
    case PROP_AUTHENTICATION_MODE:
      g_value_set_enum (value, openssl->authentication_mode);
      break;

    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, prop_id, pspec);
    }
}

static void
g_tls_server_connection_openssl_set_property (GObject      *object,
                                              guint         prop_id,
                                              const GValue *value,
                                              GParamSpec   *pspec)
{
  GTlsServerConnectionOpenssl *openssl = G_TLS_SERVER_CONNECTION_OPENSSL (object);

  switch (prop_id)
    {
    case PROP_AUTHENTICATION_MODE:
      openssl->authentication_mode = g_value_get_enum (value);
      break;

    default:
      G_OBJECT_WARN_INVALID_PROPERTY_ID (object, prop_id, pspec);
    }
}

static int
verify_callback (int             preverify_ok,
                 X509_STORE_CTX *ctx)
{
  return 1;
}

static gpointer
generate_ticket_master_key (gpointer data)
{
  guint8 *key = g_malloc (TICKET_MASTER_KEY_LENGTH);

  if (RAND_bytes (key, TICKET_MASTER_KEY_LENGTH) != 1)
    {
      g_free (key);
      return NULL;
    }

  return key;
}

/* Derives @keys from the master key and @context, like HKDF-Expand with
 * HMAC-SHA512.
 */
static gboolean
derive_ticket_keys (const guint8 *master_key,
                    GByteArray   *context,
                    guint8        keys[TICKET_KEYS_LENGTH])
{
  guint8 block[EVP_MAX_MD_SIZE];
  unsigned int block_length = 0;
  GByteArray *input;
  gsize derived = 0;
  guint8 counter;
  gboolean success = TRUE;

  input = g_byte_array_new ();

  for (counter = 1; derived < TICKET_KEYS_LENGTH; counter++)
    {
      g_byte_array_set_size (input, 0);
      g_byte_array_append (input, block, block_length);
      g_byte_array_append (input, context->data, context->len);
      g_byte_array_append (input, &counter, 1);

      if (!HMAC (EVP_sha512 (), master_key, TICKET_MASTER_KEY_LENGTH,
                 input->data, input->len, block, &block_length))
        {
          success = FALSE;
          break;
        }

      memcpy (keys + derived, block, MIN (block_length, TICKET_KEYS_LENGTH - derived));
      derived += MIN (block_length, TICKET_KEYS_LENGTH - derived);
    }

  OPENSSL_cleanse (block, sizeof (block));
  OPENSSL_cleanse (input->data, input->len);
  g_byte_array_unref (input);

  return success;
}

static gboolean
set_ticket_keys (GTlsServerConnectionOpenssl *openssl)
{
  static GOnce master_key_once = G_ONCE_INIT;
  const guint8 *master_key;
  guint8 keys[TICKET_KEYS_LENGTH];
  GTlsCertificate *cert;
  GByteArray *context;
  gboolean success;

  /* Make sure OpenSSL uses the key layout this file assumes. */
  if (SSL_CTX_get_tlsext_ticket_keys (openssl->ssl_ctx, NULL, 0) != TICKET_KEYS_LENGTH)
    return FALSE;

  master_key = g_once (&master_key_once, generate_ticket_master_key, NULL);
  if (!master_key)
    return FALSE;

  context = g_byte_array_new ();
  g_byte_array_append (context,
                       (const guint8 *)&openssl->authentication_mode,
                       sizeof (openssl->authentication_mode));

  cert = g_tls_connection_get_certificate (G_TLS_CONNECTION (openssl));
  if (cert)
    {
      unsigned char *der = NULL;
      int der_length;

      der_length = i2d_X509 (g_tls_certificate_openssl_get_cert (G_TLS_CERTIFICATE_OPENSSL (cert)), &der);
      if (der_length > 0)
        {
          g_byte_array_append (context, der, der_length);
          OPENSSL_free (der);
        }
    }

  success = derive_ticket_keys (master_key, context, keys) &&
            SSL_CTX_set_tlsext_ticket_keys (openssl->ssl_ctx, keys, sizeof (keys)) == 1;

  OPENSSL_cleanse (keys, sizeof (keys));
  g_byte_array_unref (context);

  return success;
}

/* The session in a ticket keeps the client certificate, but not its issuers,
 * so store them in the ticket too.
 */
static int
generate_ticket_cb (SSL  *ssl,
                    void *arg)
{
  STACK_OF (X509) *chain;
  GByteArray *data;
  int i;

  /* This does not include the client certificate itself on the server. It is
   * NULL if the session was resumed, and then the ticket keeps the issuers
   * stored in the previous one.
   */
  chain = SSL_get_peer_cert_chain (ssl);
  if (!chain || sk_X509_num (chain) == 0)
    return 1;

  data = g_byte_array_new ();
  for (i = 0; i < sk_X509_num (chain); i++)
    {
      X509 *x = sk_X509_value (chain, i);
      unsigned char *p;
      int length;

      length = i2d_X509 (x, NULL);
      if (length <= 0)
        {
          g_byte_array_unref (data);
          return 1;
        }

      g_byte_array_set_size (data, data->len + length);
      p = data->data + data->len - length;
      i2d_X509 (x, &p);
    }

  SSL_SESSION_set1_ticket_appdata (SSL_get_session (ssl), data->data, data->len);
  g_byte_array_unref (data);

  return 1;
}

/* Lets clients resume sessions with session tickets, so the server does not
 * need to store them.
 *
 * Tickets are encrypted with keys derived from a master key that is generated
 * once per process, the authentication mode and the server certificate. So a
 * ticket is only accepted by server connections configured like the one that
 * issued it, and other connections do a full handshake instead. The client
 * certificate of a resumed session is still verified again, because the
 * database and accept-certificate handler may differ.
 */
static void
configure_session_tickets (GTlsServerConnectionOpenssl *openssl)
{
  if (!g_tls_connection_base_get_session_resumption (G_TLS_CONNECTION_BASE (openssl)))
    {
      SSL_set_options (openssl->ssl, SSL_OP_NO_TICKET);
      SSL_set_num_tickets (openssl->ssl, 0);
      return;
    }

  if (!set_ticket_keys (openssl))
    {
      /* Tickets are then encrypted with the random keys of this connection's
       * SSL_CTX, so no other connection can resume its sessions.
       */
      g_tls_log_debug (openssl, "Could not set session ticket keys");
      return;
    }

  SSL_CTX_set_timeout (openssl->ssl_ctx, TICKET_LIFETIME_SECONDS);
  SSL_CTX_set_session_ticket_cb (openssl->ssl_ctx, generate_ticket_cb, NULL, NULL);
}

static GTlsCertificate *
g_tls_server_connection_openssl_retrieve_peer_certificate (GTlsConnectionBase *tls)
{
  GTlsServerConnectionOpenssl *openssl = G_TLS_SERVER_CONNECTION_OPENSSL (tls);
  GTlsCertificateOpenssl *result;
  STACK_OF (X509) *chain;
  void *data = NULL;
  size_t length = 0;
  X509 *peer;

  if (!SSL_session_reused (openssl->ssl))
    return G_TLS_CONNECTION_BASE_CLASS (g_tls_server_connection_openssl_parent_class)->retrieve_peer_certificate (tls);

  /* Rebuild the chain from the issuers that generate_ticket_cb() stored. */
  peer = SSL_get_peer_certificate (openssl->ssl);
  if (!peer)
    return NULL;

  chain = sk_X509_new_null ();
  sk_X509_push (chain, peer);

  if (SSL_SESSION_get0_ticket_appdata (SSL_get_session (openssl->ssl), &data, &length) == 1 && data)
    {
      const unsigned char *p = data;
      const unsigned char *end = p + length;

      while (p < end)
        {
          X509 *x = d2i_X509 (NULL, &p, end - p);

          if (!x)
            break;
          sk_X509_push (chain, x);
        }
    }

  result = g_tls_certificate_openssl_build_chain (peer, chain);
  sk_X509_pop_free (chain, X509_free);

  return G_TLS_CERTIFICATE (result);
}

static void
g_tls_server_connection_openssl_prepare_handshake (GTlsConnectionBase  *tls,
                                                   gchar              **advertised_protocols)
{
  GTlsServerConnectionOpenssl *openssl = G_TLS_SERVER_CONNECTION_OPENSSL (tls);
  GTlsConnectionBaseClass *base_class = G_TLS_CONNECTION_BASE_CLASS (g_tls_server_connection_openssl_parent_class);
  int req_mode = 0;

  switch (openssl->authentication_mode)
    {
    case G_TLS_AUTHENTICATION_REQUIRED:
      req_mode = SSL_VERIFY_PEER | SSL_VERIFY_FAIL_IF_NO_PEER_CERT;
      break;
    case G_TLS_AUTHENTICATION_REQUESTED:
      req_mode = SSL_VERIFY_PEER;
      break;
    case G_TLS_AUTHENTICATION_NONE:
    default:
      req_mode = SSL_VERIFY_NONE;
      break;
    }

  SSL_set_verify (openssl->ssl, req_mode, verify_callback);
  /* FIXME: is this ok? */
  SSL_set_verify_depth (openssl->ssl, 0);

  configure_session_tickets (openssl);

  if (base_class->prepare_handshake)
    base_class->prepare_handshake (tls, advertised_protocols);
}

static SSL *
g_tls_server_connection_openssl_get_ssl (GTlsConnectionOpenssl *connection)
{
  return G_TLS_SERVER_CONNECTION_OPENSSL (connection)->ssl;
}

static gboolean
ssl_set_certificate (SSL              *ssl,
                     GTlsCertificate  *cert,
                     GError          **error)
{
  EVP_PKEY *key;
  X509 *x;
  GTlsCertificate *issuer;
  char error_buffer[256];

  key = g_tls_certificate_openssl_get_key (G_TLS_CERTIFICATE_OPENSSL (cert));

  if (!key)
    {
      g_set_error_literal (error, G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE,
                           _("Certificate has no private key"));
      return FALSE;
    }

  ERR_clear_error ();

  /* Note, order is important. If a certificate has been set previously,
   * OpenSSL requires that the new certificate is set _before_ the new
   * private key is set. */
  x = g_tls_certificate_openssl_get_cert (G_TLS_CERTIFICATE_OPENSSL (cert));
  if (SSL_use_certificate (ssl, x) <= 0)
    {
      ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
      g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE,
                   _("There is a problem with the certificate: %s"),
                   error_buffer);
      return FALSE;
    }

  if (SSL_use_PrivateKey (ssl, key) <= 0)
    {
      ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
      g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE,
                   _("There is a problem with the certificate private key: %s"),
                   error_buffer);
      return FALSE;
    }

  if (SSL_clear_chain_certs (ssl) == 0)
    {
      ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
      g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE,
                   _("There was a problem clearing the chain certificates: %s"),
                   error_buffer);
      return FALSE;
    }

  /* Add all the issuers to create the full certificate chain */
  for (issuer = g_tls_certificate_get_issuer (G_TLS_CERTIFICATE (cert));
       issuer;
       issuer = g_tls_certificate_get_issuer (issuer))
    {
      X509 *issuer_x;

      issuer_x = g_tls_certificate_openssl_get_cert (G_TLS_CERTIFICATE_OPENSSL (issuer));

      /* Be careful here and duplicate the certificate since the ssl object
       * will take the ownership
       */
      if (SSL_add1_chain_cert (ssl, issuer_x) == 0)
        {
          ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
          g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_BAD_CERTIFICATE,
                       _("There was a problem adding the chain certificate: %s"),
                       error_buffer);
          return FALSE;
        }
    }

  return TRUE;
}

static void
on_certificate_changed (GObject    *object,
                        GParamSpec *spec,
                        gpointer    user_data)
{
  SSL *ssl;
  GTlsCertificate *cert;

  ssl = g_tls_server_connection_openssl_get_ssl (G_TLS_CONNECTION_OPENSSL (object));
  cert = g_tls_connection_get_certificate (G_TLS_CONNECTION (object));

  if (ssl && cert)
    ssl_set_certificate (ssl, cert, NULL);
}

static void
g_tls_server_connection_openssl_class_init (GTlsServerConnectionOpensslClass *klass)
{
  GObjectClass *gobject_class = G_OBJECT_CLASS (klass);
  GTlsConnectionBaseClass *base_class = G_TLS_CONNECTION_BASE_CLASS (klass);
  GTlsConnectionOpensslClass *connection_class = G_TLS_CONNECTION_OPENSSL_CLASS (klass);

  gobject_class->finalize = g_tls_server_connection_openssl_finalize;
  gobject_class->get_property = g_tls_server_connection_openssl_get_property;
  gobject_class->set_property = g_tls_server_connection_openssl_set_property;

  base_class->prepare_handshake = g_tls_server_connection_openssl_prepare_handshake;
  base_class->retrieve_peer_certificate = g_tls_server_connection_openssl_retrieve_peer_certificate;

  connection_class->get_ssl = g_tls_server_connection_openssl_get_ssl;

  g_object_class_override_property (gobject_class, PROP_AUTHENTICATION_MODE, "authentication-mode");
}

static void
g_tls_server_connection_openssl_init (GTlsServerConnectionOpenssl *openssl)
{
}

static void
g_tls_server_connection_openssl_server_connection_interface_init (GTlsServerConnectionInterface *iface)
{
}

static gboolean
set_cipher_list (GTlsServerConnectionOpenssl  *server,
                 GError                      **error)
{
  const gchar *cipher_list;

  cipher_list = g_getenv ("G_TLS_OPENSSL_CIPHER_LIST");
  if (cipher_list)
    {
      ERR_clear_error ();
      if (!SSL_CTX_set_cipher_list (server->ssl_ctx, cipher_list))
        {
          char error_buffer[256];
          ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
          g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_MISC,
                       _("Could not set TLS cipher list: %s"),
                       error_buffer);
          return FALSE;
        }
    }

  return TRUE;
}

static gboolean
set_max_protocol (GTlsServerConnectionOpenssl  *server,
                  GError                      **error)
{
  const gchar *proto;

  proto = g_getenv ("G_TLS_OPENSSL_MAX_PROTO");
  if (proto)
    {
      gint64 version = g_ascii_strtoll (proto, NULL, 0);

      if (version > 0 && version < G_MAXINT)
        {
          ERR_clear_error ();
          if (!SSL_CTX_set_max_proto_version (server->ssl_ctx, (int)version))
            {
              char error_buffer[256];
              ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
              g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_MISC,
                           _("Could not set MAX protocol to %d: %s"),
                           (int)version, error_buffer);
              return FALSE;
            }
        }
    }

  return TRUE;
}

static void
set_signature_algorithm_list (GTlsServerConnectionOpenssl *server)
{
  const gchar *signature_algorithm_list;

  signature_algorithm_list = g_getenv ("G_TLS_OPENSSL_SIGNATURE_ALGORITHM_LIST");
  if (!signature_algorithm_list)
    return;

  SSL_CTX_set1_sigalgs_list (server->ssl_ctx, signature_algorithm_list);
}

static void
set_curve_list (GTlsServerConnectionOpenssl *server)
{
  const gchar *curve_list;

  curve_list = g_getenv ("G_TLS_OPENSSL_CURVE_LIST");
  if (!curve_list)
    return;

  SSL_CTX_set1_curves_list (server->ssl_ctx, curve_list);
}

static gboolean
g_tls_server_connection_openssl_initable_init (GInitable       *initable,
                                               GCancellable    *cancellable,
                                               GError         **error)
{
  GTlsServerConnectionOpenssl *server = G_TLS_SERVER_CONNECTION_OPENSSL (initable);
  GTlsCertificate *cert;
  long options;
  char error_buffer[256];

  ERR_clear_error ();

  server->session = SSL_SESSION_new ();
  if (!server->session)
    {
      ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
      g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_MISC,
                   _("Could not create TLS session: %s"),
                   error_buffer);
      return FALSE;
    }

  server->ssl_ctx = SSL_CTX_new (g_tls_connection_base_is_dtls (G_TLS_CONNECTION_BASE (server))
                                 ? DTLS_server_method ()
                                 : TLS_server_method ());
  if (!server->ssl_ctx)
    {
      ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
      g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_MISC,
                   _("Could not create TLS context: %s"),
                   error_buffer);
      return FALSE;
    }

  if (!set_cipher_list (server, error))
    return FALSE;

  if (!set_max_protocol (server, error))
    return FALSE;

  /* Only TLS 1.2 or higher */
  options = SSL_OP_NO_COMPRESSION |
            SSL_OP_CIPHER_SERVER_PREFERENCE |
            SSL_OP_NO_RENEGOTIATION |
            SSL_OP_SINGLE_ECDH_USE |
            SSL_OP_NO_SSLv2 |
            SSL_OP_NO_SSLv3 |
            SSL_OP_NO_TLSv1 |
            SSL_OP_NO_TLSv1_1;
  SSL_CTX_set_options (server->ssl_ctx, options);

  if (!SSL_CTX_set_session_id_context (server->ssl_ctx,
                                       (const unsigned char *)SESSION_ID_CONTEXT,
                                       sizeof (SESSION_ID_CONTEXT) - 1))
    {
      ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
      g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_MISC,
                   _("Could not create TLS context: %s"),
                   error_buffer);
      return FALSE;
    }

  SSL_CTX_add_session (server->ssl_ctx, server->session);

  set_signature_algorithm_list (server);
  set_curve_list (server);

  cert = g_tls_connection_get_certificate (G_TLS_CONNECTION (initable));

  ERR_clear_error ();
  server->ssl = SSL_new (server->ssl_ctx);
  if (!server->ssl)
    {
      ERR_error_string_n (ERR_get_error (), error_buffer, sizeof (error_buffer));
      g_set_error (error, G_TLS_ERROR, G_TLS_ERROR_MISC,
                   _("Could not create TLS connection: %s"),
                   error_buffer);
      return FALSE;
    }

  if (cert && !ssl_set_certificate (server->ssl, cert, error))
    return FALSE;

  SSL_set_accept_state (server->ssl);

  if (!g_tls_server_connection_openssl_parent_initable_iface->
      init (initable, cancellable, error))
    return FALSE;

  g_signal_connect (server, "notify::certificate", G_CALLBACK (on_certificate_changed), NULL);

  return TRUE;
}

static void
g_tls_server_connection_openssl_initable_interface_init (GInitableIface  *iface)
{
  g_tls_server_connection_openssl_parent_initable_iface = g_type_interface_peek_parent (iface);

  iface->init = g_tls_server_connection_openssl_initable_init;
}
