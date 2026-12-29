///|
/// Runtime loader for OpenSSL using dlopen/dlsym.

///|
priv suberror DynamicLibraryError {
  DynamicLibraryError(String)
}

///|
impl Show for DynamicLibraryError with fn output(self, logger) {
  let DynamicLibraryError(msg) = self
  logger.write_string("DynamicLibraryError(")
  logger.write_object(msg)
  logger.write_string(")")
}

///|
suberror OpenSslError {
  LoadFailed(String)
  SymbolMissing(DynamicLibraryError)
}

///|
priv struct DynamicLibrary(@c.Pointer[Unit])

///|
#cfg(platform="windows")
#borrow(path)
extern "c" fn dlopen(path : String) -> @c.Pointer[Unit] = "openssl_mbt_dlopen"

///|
#cfg(not(platform="windows"))
#borrow(path)
extern "c" fn dlopen(path : Bytes) -> @c.Pointer[Unit] = "openssl_mbt_dlopen"

///|
#borrow(symbol)
extern "c" fn dlsym(
  handle : @c.Pointer[Unit],
  symbol : Bytes,
) -> @c.Pointer[Unit] = "openssl_mbt_dlsym"

///|
extern "c" fn dlclose(handle : @c.Pointer[Unit]) -> Int32 = "openssl_mbt_dlclose"

///|
#cfg(platform="windows")
extern "c" fn dlerror() -> String = "openssl_mbt_dlerror"

///|
#cfg(not(platform="windows"))
extern "c" fn dlerror() -> Bytes = "openssl_mbt_dlerror"

///|
#cfg(platform="windows")
fn dlerror_as_string() -> String {
  dlerror()
}

///|
#cfg(not(platform="windows"))
fn dlerror_as_string() -> String {
  @encoding/utf8.decode_lossy(dlerror())
}

///|
fn utf8_cstr(s : String) -> Bytes {
  let buf = Buffer()
  buf.write_bytesview(@encoding/utf8.encode(s))
  buf.write_byte(b'\x00')
  buf.contents()
}

///|
#cfg(platform="windows")
fn DynamicLibrary::try_open(path : String) -> DynamicLibrary? {
  let handle = dlopen(path + "\u{0}")
  if handle.is_null() {
    None
  } else {
    Some(DynamicLibrary(handle))
  }
}

///|
#cfg(not(platform="windows"))
fn DynamicLibrary::try_open(path : String) -> DynamicLibrary? {
  let handle = dlopen(utf8_cstr(path))
  if handle.is_null() {
    None
  } else {
    Some(DynamicLibrary(handle))
  }
}

///|
fn[T] DynamicLibrary::funcref(
  self : DynamicLibrary,
  symbol : String,
) -> FuncRef[T] raise DynamicLibraryError {
  let ptr = dlsym(self.0, utf8_cstr(symbol))
  if ptr.is_null() {
    raise DynamicLibraryError(dlerror_as_string())
  }
  ptr.unsafe_into()
}

///|
fn DynamicLibrary::close(
  self : DynamicLibrary,
) -> Unit raise DynamicLibraryError {
  if dlclose(self.0) != 0 {
    raise DynamicLibraryError(dlerror_as_string())
  }
}

///|
pub impl Show for OpenSslError with fn output(self, logger) {
  match self {
    LoadFailed(message) => {
      logger.write_string("LoadFailed(")
      logger.write_object(message)
      logger.write_string(")")
    }
    SymbolMissing(error) => {
      logger.write_string("SymbolMissing(")
      logger.write_object(error)
      logger.write_string(")")
    }
  }
}

///|
priv struct OpenSsl {
  dl_ssl : DynamicLibrary
  dl_crypto : DynamicLibrary
  init_ssl : FuncRef[(UInt64, @c.Pointer[Unit]) -> Int32]
  tls_client_method : FuncRef[() -> SslMethod]
  tls_server_method : FuncRef[() -> SslMethod]
  ssl_ctx_new : FuncRef[(SslMethod) -> SslCtx]
  ssl_ctx_set_cert_store : FuncRef[(SslCtx, X509Store) -> Unit]
  ssl_ctx_set_verify : FuncRef[(SslCtx, Int32) -> Unit]
  ssl_ctx_ctrl : FuncRef[(SslCtx, Int32, Int64, @c.Pointer[Unit]) -> Int64]
  ssl_ctrl : FuncRef[(Ssl, Int32, Int64, @c.Pointer[Unit]) -> Int64]
  ssl_ctx_set_options : FuncRef[(SslCtx, UInt64) -> UInt64]
  ssl_ctx_clear_options : FuncRef[(SslCtx, UInt64) -> UInt64]
  ssl_ctx_get_options : FuncRef[(SslCtx) -> UInt64]
  ssl_set_options : FuncRef[(Ssl, UInt64) -> UInt64]
  ssl_clear_options : FuncRef[(Ssl, UInt64) -> UInt64]
  ssl_get_options : FuncRef[(Ssl) -> UInt64]
  ssl_ctx_set_default_verify_paths : FuncRef[(SslCtx) -> Int32]
  ssl_ctx_set_cipher_list : FuncRef[(SslCtx, @c.Pointer[Byte]) -> Int32]
  ssl_set_cipher_list : FuncRef[(Ssl, @c.Pointer[Byte]) -> Int32]
  ssl_ctx_set_ciphersuites : FuncRef[(SslCtx, @c.Pointer[Byte]) -> Int32]
  ssl_set_ciphersuites : FuncRef[(Ssl, @c.Pointer[Byte]) -> Int32]
  ssl_ctx_use_certificate : FuncRef[(SslCtx, X509) -> Int32]
  ssl_ctx_use_private_key : FuncRef[(SslCtx, EvpPkey) -> Int32]
  ssl_ctx_free : FuncRef[(SslCtx) -> Unit]
  ssl_new : FuncRef[(SslCtx) -> Ssl]
  ssl_set_fd : FuncRef[(Ssl, Int32) -> Int32]
  ssl_set1_host : FuncRef[(Ssl, @c.Pointer[Byte]) -> Int32]
  ssl_set_accept_state : FuncRef[(Ssl) -> Unit]
  ssl_do_handshake : FuncRef[(Ssl) -> Int32]
  ssl_connect : FuncRef[(Ssl) -> Int32]
  ssl_accept : FuncRef[(Ssl) -> Int32]
  ssl_shutdown : FuncRef[(Ssl) -> Int32]
  ssl_free : FuncRef[(Ssl) -> Unit]
  ssl_read : FuncRef[(Ssl, @c.Pointer[Byte], Int32) -> Int32]
  ssl_write : FuncRef[(Ssl, @c.Pointer[Byte], Int32) -> Int32]
  ssl_get_error : FuncRef[(Ssl, Int32) -> SslError]
  ssl_get_version : FuncRef[(Ssl) -> @c.Pointer[Byte]]
  ssl_version : FuncRef[(Ssl) -> Int32]
  ssl_client_version : FuncRef[(Ssl) -> Int32]
  ssl_get0_peer_certificate : FuncRef[(Ssl) -> @c.Pointer[Unit]]
  ssl_get1_peer_certificate : FuncRef[(Ssl) -> @c.Pointer[Unit]]
  ssl_get_verify_result : FuncRef[(Ssl) -> Int64]
  ssl_set_bio : FuncRef[(Ssl, Bio, Bio) -> Unit]
  ssl_ctx_use_private_key_file : FuncRef[
    (SslCtx, @c.Pointer[Byte], Int32) -> Int32,
  ]
  ssl_ctx_use_certificate_file : FuncRef[
    (SslCtx, @c.Pointer[Byte], Int32) -> Int32,
  ]
  x509_store_new : FuncRef[() -> X509Store]
  x509_store_free : FuncRef[(X509Store) -> Unit]
  x509_store_add_cert : FuncRef[(X509Store, X509) -> Int32]
  x509_free : FuncRef[(X509) -> Unit]
  x509_get_subject_name : FuncRef[(X509) -> X509Name]
  x509_get_issuer_name : FuncRef[(X509) -> X509Name]
  pem_read_bio_x509 : FuncRef[(Bio) -> X509]
  bio_new_mem_buf : FuncRef[(@c.Pointer[Byte], Int32) -> Bio]
  bio_free : FuncRef[(Bio) -> Int32]
  pem_read_bio_private_key : FuncRef[(Bio) -> EvpPkey]
  evp_pkey_free : FuncRef[(EvpPkey) -> Unit]
  bio_s_mem : FuncRef[() -> BioMethod]
  bio_new : FuncRef[(BioMethod) -> Bio]
  bio_read : FuncRef[(Bio, @c.Pointer[Byte], Int32) -> Int32]
  bio_read_ex : FuncRef[
    (Bio, @c.Pointer[Byte], UInt64, @c.Pointer[UInt64]) -> Int32,
  ]
  bio_write : FuncRef[(Bio, @c.Pointer[Byte], Int32) -> Int32]
  bio_write_ex : FuncRef[
    (Bio, @c.Pointer[Byte], UInt64, @c.Pointer[UInt64]) -> Int32,
  ]
  bio_ctrl : FuncRef[(Bio, Int32, Int64, @c.Pointer[Unit]) -> Int64]
  bio_ctrl_pending : FuncRef[(Bio) -> UInt64]
  bio_ctrl_wpending : FuncRef[(Bio) -> UInt64]
  err_get_error : FuncRef[() -> UInt64]
  err_peek_error : FuncRef[() -> UInt64]
  err_error_string_n : FuncRef[(UInt64, @c.Pointer[Byte], Int32) -> Unit]
}

///|
let openssl : Result[OpenSsl, OpenSslError] = Ok(load()) catch { e => Err(e) }

///|
fn ensure_openssl() -> OpenSsl raise OpenSslError {
  openssl.unwrap_or_error()
}

///|
fn load_library(paths : Array[String]) -> DynamicLibrary? {
  for path in paths {
    match DynamicLibrary::try_open(path) {
      Some(dl) => return Some(dl)
      None => ()
    }
  } nobreak {
    None
  }
}

///|
fn home_dir() -> String raise {
  match @async.platform {
    Windows =>
      match @env.get_env_var("USERPROFILE") {
        Some(dir) if !dir.is_empty() => dir
        _ =>
          match (@env.get_env_var("HOMEDRIVE"), @env.get_env_var("HOMEPATH")) {
            (Some(drive), Some(path)) if !drive.is_empty() || !path.is_empty() =>
              drive + path
            _ =>
              match @env.get_env_var("HOME") {
                Some(dir) if !dir.is_empty() => dir
                _ => fail("Unable to determine user home directory")
              }
          }
      }
    _ =>
      match @env.get_env_var("HOME") {
        Some(dir) if !dir.is_empty() => dir
        _ => fail("Unable to determine user home directory")
      }
  }
}

///|
fn moon_home() -> String raise {
  if @env.get_env_var("MOON_HOME") is Some(home) {
    return home
  }
  (@path.Path(home_dir()) / ".moon").to_string()
}

///|
fn build_paths(names : Array[String]) -> Array[String] raise {
  let paths = []
  if @env.get_env_var("OPENSSL_LIB_DIR") is Some(dir) {
    for name in names {
      paths.push((@path.Path(dir) / name).to_string())
    }
  }
  match @env.current_dir() {
    None => ()
    Some(dir) =>
      for name in names {
        paths.push((@path.Path(dir) / name).to_string())
      }
  }
  let home = moon_home()
  for name in names {
    paths.push((@path.Path(home) / "lib" / name).to_string())
  }
  paths
}

///|
fn lib_names_ssl() -> Array[String] raise OpenSslError {
  match @async.platform {
    MacOS => ["libssl.dylib", "libssl.3.dylib"]
    Linux => ["libssl.so", "libssl.so.3"]
    _ => raise LoadFailed("Unsupported platform for OpenSSL loader")
  }
}

///|
fn lib_names_crypto() -> Array[String] raise OpenSslError {
  match @async.platform {
    MacOS => ["libcrypto.dylib", "libcrypto.3.dylib"]
    Linux => ["libcrypto.so", "libcrypto.so.3"]
    _ => raise LoadFailed("Unsupported platform for OpenSSL loader")
  }
}

///|
fn init {
  ignore(
    @c.atexit(() => {
      match openssl {
        Ok(openssl) => {
          openssl.dl_ssl.close() catch {
            _ => ()
          }
          openssl.dl_crypto.close() catch {
            _ => ()
          }
        }
        _ => ()
      }
    }),
  )
}

///|
fn load() -> OpenSsl raise OpenSslError {
  let ssl_paths = build_paths(lib_names_ssl()) catch {
    error => raise LoadFailed("Failed to build libssl paths: \{error}")
  }
  let crypto_paths = build_paths(lib_names_crypto()) catch {
    error => raise LoadFailed("Failed to build libcrypto paths: \{error}")
  }
  let dl_ssl = match load_library(ssl_paths) {
    Some(dl) => dl
    None =>
      raise LoadFailed(
        "Could not load libssl library, tried paths: " +
        @debug.to_string(ssl_paths),
      )
  }
  let dl_crypto = match load_library(crypto_paths) {
    Some(dl) => dl
    None =>
      raise LoadFailed(
        "Could not load libcrypto library, tried paths: " +
        @debug.to_string(crypto_paths),
      )
  }
  let init_ssl : FuncRef[(UInt64, @c.Pointer[Unit]) -> Int32] = dl_ssl.funcref(
    "OPENSSL_init_ssl",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let tls_client_method : FuncRef[() -> SslMethod] = dl_ssl.funcref(
    "TLS_client_method",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let tls_server_method : FuncRef[() -> SslMethod] = dl_ssl.funcref(
    "TLS_server_method",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_new : FuncRef[(SslMethod) -> SslCtx] = dl_ssl.funcref(
    "SSL_CTX_new",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_set_cert_store : FuncRef[(SslCtx, X509Store) -> Unit] = dl_ssl.funcref(
    "SSL_CTX_set_cert_store",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_set_verify : FuncRef[(SslCtx, Int32) -> Unit] = dl_ssl.funcref(
    "SSL_CTX_set_verify",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_ctrl : FuncRef[(SslCtx, Int32, Int64, @c.Pointer[Unit]) -> Int64] = dl_ssl.funcref(
    "SSL_CTX_ctrl",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctrl : FuncRef[(Ssl, Int32, Int64, @c.Pointer[Unit]) -> Int64] = dl_ssl.funcref(
    "SSL_ctrl",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_set_options : FuncRef[(SslCtx, UInt64) -> UInt64] = dl_ssl.funcref(
    "SSL_CTX_set_options",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_clear_options : FuncRef[(SslCtx, UInt64) -> UInt64] = dl_ssl.funcref(
    "SSL_CTX_clear_options",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_get_options : FuncRef[(SslCtx) -> UInt64] = dl_ssl.funcref(
    "SSL_CTX_get_options",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_set_options : FuncRef[(Ssl, UInt64) -> UInt64] = dl_ssl.funcref(
    "SSL_set_options",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_clear_options : FuncRef[(Ssl, UInt64) -> UInt64] = dl_ssl.funcref(
    "SSL_clear_options",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_get_options : FuncRef[(Ssl) -> UInt64] = dl_ssl.funcref(
    "SSL_get_options",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_set_default_verify_paths : FuncRef[(SslCtx) -> Int32] = dl_ssl.funcref(
    "SSL_CTX_set_default_verify_paths",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_set_cipher_list : FuncRef[(SslCtx, @c.Pointer[Byte]) -> Int32] = dl_ssl.funcref(
    "SSL_CTX_set_cipher_list",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_set_cipher_list : FuncRef[(Ssl, @c.Pointer[Byte]) -> Int32] = dl_ssl.funcref(
    "SSL_set_cipher_list",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_set_ciphersuites : FuncRef[(SslCtx, @c.Pointer[Byte]) -> Int32] = dl_ssl.funcref(
    "SSL_CTX_set_ciphersuites",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_set_ciphersuites : FuncRef[(Ssl, @c.Pointer[Byte]) -> Int32] = dl_ssl.funcref(
    "SSL_set_ciphersuites",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_use_certificate : FuncRef[(SslCtx, X509) -> Int32] = dl_ssl.funcref(
    "SSL_CTX_use_certificate",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_use_private_key : FuncRef[(SslCtx, EvpPkey) -> Int32] = dl_ssl.funcref(
    "SSL_CTX_use_PrivateKey",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_free : FuncRef[(SslCtx) -> Unit] = dl_ssl.funcref("SSL_CTX_free") catch {
    error => raise SymbolMissing(error)
  }
  let ssl_new : FuncRef[(SslCtx) -> Ssl] = dl_ssl.funcref("SSL_new") catch {
    error => raise SymbolMissing(error)
  }
  let ssl_set_fd : FuncRef[(Ssl, Int32) -> Int32] = dl_ssl.funcref("SSL_set_fd") catch {
    error => raise SymbolMissing(error)
  }
  let ssl_set1_host : FuncRef[(Ssl, @c.Pointer[Byte]) -> Int32] = dl_ssl.funcref(
    "SSL_set1_host",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_set_accept_state : FuncRef[(Ssl) -> Unit] = dl_ssl.funcref(
    "SSL_set_accept_state",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_do_handshake : FuncRef[(Ssl) -> Int32] = dl_ssl.funcref(
    "SSL_do_handshake",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_connect : FuncRef[(Ssl) -> Int32] = dl_ssl.funcref("SSL_connect") catch {
    error => raise SymbolMissing(error)
  }
  let ssl_accept : FuncRef[(Ssl) -> Int32] = dl_ssl.funcref("SSL_accept") catch {
    error => raise SymbolMissing(error)
  }
  let ssl_shutdown : FuncRef[(Ssl) -> Int32] = dl_ssl.funcref("SSL_shutdown") catch {
    error => raise SymbolMissing(error)
  }
  let ssl_free : FuncRef[(Ssl) -> Unit] = dl_ssl.funcref("SSL_free") catch {
    error => raise SymbolMissing(error)
  }
  let ssl_read : FuncRef[(Ssl, @c.Pointer[Byte], Int32) -> Int32] = dl_ssl.funcref(
    "SSL_read",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_write : FuncRef[(Ssl, @c.Pointer[Byte], Int32) -> Int32] = dl_ssl.funcref(
    "SSL_write",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_get_error : FuncRef[(Ssl, Int32) -> SslError] = dl_ssl.funcref(
    "SSL_get_error",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_get_version : FuncRef[(Ssl) -> @c.Pointer[Byte]] = dl_ssl.funcref(
    "SSL_get_version",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_version : FuncRef[(Ssl) -> Int32] = dl_ssl.funcref("SSL_version") catch {
    error => raise SymbolMissing(error)
  }
  let ssl_client_version : FuncRef[(Ssl) -> Int32] = dl_ssl.funcref(
    "SSL_client_version",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_get0_peer_certificate : FuncRef[(Ssl) -> @c.Pointer[Unit]] = dl_ssl.funcref(
    "SSL_get0_peer_certificate",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_get1_peer_certificate : FuncRef[(Ssl) -> @c.Pointer[Unit]] = dl_ssl.funcref(
    "SSL_get1_peer_certificate",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_get_verify_result : FuncRef[(Ssl) -> Int64] = dl_ssl.funcref(
    "SSL_get_verify_result",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_set_bio : FuncRef[(Ssl, Bio, Bio) -> Unit] = dl_ssl.funcref(
    "SSL_set_bio",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_use_private_key_file : FuncRef[
    (SslCtx, @c.Pointer[Byte], Int32) -> Int32,
  ] = dl_ssl.funcref("SSL_CTX_use_PrivateKey_file") catch {
    error => raise SymbolMissing(error)
  }
  let ssl_ctx_use_certificate_file : FuncRef[
    (SslCtx, @c.Pointer[Byte], Int32) -> Int32,
  ] = dl_ssl.funcref("SSL_CTX_use_certificate_file") catch {
    error => raise SymbolMissing(error)
  }
  let x509_store_new : FuncRef[() -> X509Store] = dl_crypto.funcref(
    "X509_STORE_new",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let x509_store_free : FuncRef[(X509Store) -> Unit] = dl_crypto.funcref(
    "X509_STORE_free",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let x509_store_add_cert : FuncRef[(X509Store, X509) -> Int32] = dl_crypto.funcref(
    "X509_STORE_add_cert",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let x509_free : FuncRef[(X509) -> Unit] = dl_crypto.funcref("X509_free") catch {
    error => raise SymbolMissing(error)
  }
  let x509_get_subject_name : FuncRef[(X509) -> X509Name] = dl_crypto.funcref(
    "X509_get_subject_name",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let x509_get_issuer_name : FuncRef[(X509) -> X509Name] = dl_crypto.funcref(
    "X509_get_issuer_name",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let pem_read_bio_x509 : FuncRef[(Bio) -> X509] = dl_crypto.funcref(
    "PEM_read_bio_X509",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let bio_new_mem_buf : FuncRef[(@c.Pointer[Byte], Int32) -> Bio] = dl_crypto.funcref(
    "BIO_new_mem_buf",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let bio_free : FuncRef[(Bio) -> Int32] = dl_crypto.funcref("BIO_free") catch {
    error => raise SymbolMissing(error)
  }
  let pem_read_bio_private_key : FuncRef[(Bio) -> EvpPkey] = dl_crypto.funcref(
    "PEM_read_bio_PrivateKey",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let evp_pkey_free : FuncRef[(EvpPkey) -> Unit] = dl_crypto.funcref(
    "EVP_PKEY_free",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let bio_s_mem : FuncRef[() -> BioMethod] = dl_crypto.funcref("BIO_s_mem") catch {
    error => raise SymbolMissing(error)
  }
  let bio_new : FuncRef[(BioMethod) -> Bio] = dl_crypto.funcref("BIO_new") catch {
    error => raise SymbolMissing(error)
  }
  let bio_read : FuncRef[(Bio, @c.Pointer[Byte], Int32) -> Int32] = dl_crypto.funcref(
    "BIO_read",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let bio_read_ex : FuncRef[
    (Bio, @c.Pointer[Byte], UInt64, @c.Pointer[UInt64]) -> Int32,
  ] = dl_crypto.funcref("BIO_read_ex") catch {
    error => raise SymbolMissing(error)
  }
  let bio_write : FuncRef[(Bio, @c.Pointer[Byte], Int32) -> Int32] = dl_crypto.funcref(
    "BIO_write",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let bio_write_ex : FuncRef[
    (Bio, @c.Pointer[Byte], UInt64, @c.Pointer[UInt64]) -> Int32,
  ] = dl_crypto.funcref("BIO_write_ex") catch {
    error => raise SymbolMissing(error)
  }
  let bio_ctrl : FuncRef[(Bio, Int32, Int64, @c.Pointer[Unit]) -> Int64] = dl_crypto.funcref(
    "BIO_ctrl",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let bio_ctrl_pending : FuncRef[(Bio) -> UInt64] = dl_crypto.funcref(
    "BIO_ctrl_pending",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let bio_ctrl_wpending : FuncRef[(Bio) -> UInt64] = dl_crypto.funcref(
    "BIO_ctrl_wpending",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let err_get_error : FuncRef[() -> UInt64] = dl_crypto.funcref("ERR_get_error") catch {
    error => raise SymbolMissing(error)
  }
  let err_peek_error : FuncRef[() -> UInt64] = dl_crypto.funcref(
    "ERR_peek_error",
  ) catch {
    error => raise SymbolMissing(error)
  }
  let err_error_string_n : FuncRef[(UInt64, @c.Pointer[Byte], Int32) -> Unit] = dl_crypto.funcref(
    "ERR_error_string_n",
  ) catch {
    error => raise SymbolMissing(error)
  }
  {
    dl_ssl,
    dl_crypto,
    init_ssl,
    tls_client_method,
    tls_server_method,
    ssl_ctx_new,
    ssl_ctx_set_cert_store,
    ssl_ctx_set_verify,
    ssl_ctx_ctrl,
    ssl_ctrl,
    ssl_ctx_set_options,
    ssl_ctx_clear_options,
    ssl_ctx_get_options,
    ssl_set_options,
    ssl_clear_options,
    ssl_get_options,
    ssl_ctx_set_default_verify_paths,
    ssl_ctx_set_cipher_list,
    ssl_set_cipher_list,
    ssl_ctx_set_ciphersuites,
    ssl_set_ciphersuites,
    ssl_ctx_use_certificate,
    ssl_ctx_use_private_key,
    ssl_ctx_free,
    ssl_new,
    ssl_set_fd,
    ssl_set1_host,
    ssl_set_accept_state,
    ssl_do_handshake,
    ssl_connect,
    ssl_accept,
    ssl_shutdown,
    ssl_free,
    ssl_read,
    ssl_write,
    ssl_get_error,
    ssl_get_version,
    ssl_version,
    ssl_client_version,
    ssl_get0_peer_certificate,
    ssl_get1_peer_certificate,
    ssl_get_verify_result,
    ssl_set_bio,
    ssl_ctx_use_private_key_file,
    ssl_ctx_use_certificate_file,
    x509_store_new,
    x509_store_free,
    x509_store_add_cert,
    x509_free,
    x509_get_subject_name,
    x509_get_issuer_name,
    pem_read_bio_x509,
    bio_new_mem_buf,
    bio_free,
    pem_read_bio_private_key,
    evp_pkey_free,
    bio_s_mem,
    bio_new,
    bio_read,
    bio_read_ex,
    bio_write,
    bio_write_ex,
    bio_ctrl,
    bio_ctrl_pending,
    bio_ctrl_wpending,
    err_get_error,
    err_peek_error,
    err_error_string_n,
  }
}
