//! Schema Loader
//!
//! Handles loading schemas from files and URLs.

use super::source::SchemaSource;
use anyhow::{Context, Result};
use std::fs;
use std::path::Path;

/// Timeout for fetching a schema from a URL
#[cfg(feature = "schema-validation")]
const URL_FETCH_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(30);

/// Schema loader for file and URL sources
#[derive(Debug, Default)]
pub struct SchemaLoader {
    _private: (),
}

impl SchemaLoader {
    /// Create a new schema loader
    pub fn new() -> Self {
        Self::default()
    }

    /// Load schema content from source
    pub fn load(&self, source: &SchemaSource) -> Result<String> {
        match source {
            SchemaSource::File(path) => self.load_file(path),
            SchemaSource::Url(url) => self.load_url(url),
            SchemaSource::Inline(content) => Ok(content.clone()),
        }
    }

    /// Load schema from file
    fn load_file(&self, path: &Path) -> Result<String> {
        fs::read_to_string(path)
            .with_context(|| format!("Failed to read schema file: {}", path.display()))
    }

    /// Load schema from URL
    ///
    /// Schemas are loaded while the engine is built, which happens inside the
    /// agent's async runtime (on startup and on every Configure). The blocking
    /// reqwest client must not be created, used or dropped on a runtime
    /// thread (it panics there), so the fetch runs on its own OS thread.
    #[cfg(feature = "schema-validation")]
    fn load_url(&self, url: &str) -> Result<String> {
        let owned_url = url.to_string();
        std::thread::Builder::new()
            .name("schema-fetch".to_string())
            .spawn(move || fetch_url(&owned_url))
            .context("Failed to spawn schema fetch thread")?
            .join()
            .map_err(|_| anyhow::anyhow!("Schema fetch thread panicked for URL: {}", url))?
    }

    #[cfg(not(feature = "schema-validation"))]
    fn load_url(&self, url: &str) -> Result<String> {
        anyhow::bail!(
            "URL loading requires the 'schema-validation' feature. Cannot load: {}",
            url
        )
    }
}

/// Fetch a schema over HTTP(S) with the blocking client.
///
/// Must not run on an async runtime thread; see [`SchemaLoader::load_url`].
#[cfg(feature = "schema-validation")]
fn fetch_url(url: &str) -> Result<String> {
    let client = reqwest::blocking::Client::builder()
        .timeout(URL_FETCH_TIMEOUT)
        .build()
        .context("Failed to build HTTP client for schema fetching")?;

    let response = client
        .get(url)
        .header("Accept", "application/json, application/yaml, text/plain")
        .send()
        .with_context(|| format!("Failed to fetch schema from URL: {}", url))?;

    if !response.status().is_success() {
        anyhow::bail!(
            "Failed to fetch schema from {}: HTTP {}",
            url,
            response.status()
        );
    }

    response
        .text()
        .with_context(|| format!("Failed to read schema response from: {}", url))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use tempfile::NamedTempFile;

    #[test]
    fn test_load_file() {
        let mut file = NamedTempFile::new().unwrap();
        writeln!(file, "openapi: 3.0.0").unwrap();

        let loader = SchemaLoader::new();
        let source = SchemaSource::File(file.path().to_path_buf());
        let content = loader.load(&source).unwrap();

        assert!(content.contains("openapi"));
    }

    #[test]
    fn test_load_inline() {
        let loader = SchemaLoader::new();
        let source = SchemaSource::Inline("type Query { test: String }".to_string());
        let content = loader.load(&source).unwrap();

        assert!(content.contains("Query"));
    }

    #[test]
    fn test_load_missing_file() {
        let loader = SchemaLoader::new();
        let source = SchemaSource::File("/nonexistent/path/schema.yaml".into());
        let result = loader.load(&source);

        assert!(result.is_err());
    }

    /// Loading a URL schema happens while the engine is built inside the
    /// agent's runtime; the blocking client must not panic there.
    #[cfg(feature = "schema-validation")]
    #[tokio::test]
    async fn test_load_url_inside_async_runtime() {
        use std::io::{Read, Write as _};

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut socket, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            let _ = socket.read(&mut buf).unwrap();
            let body = "openapi: 3.0.0";
            write!(
                socket,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            )
            .unwrap();
        });

        let loader = SchemaLoader::new();
        let source = SchemaSource::Url(format!("http://{addr}/openapi.yaml"));
        let content = loader.load(&source).unwrap();
        server.join().unwrap();

        assert_eq!(content, "openapi: 3.0.0");
    }
}
