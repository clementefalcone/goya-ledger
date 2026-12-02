use serde_json::Value;

const PRODUCTION_HOSTS: [&str; 5] = ["v0", "v1", "v2", "v3", "162.254.32.12"];
const PRODUCTION_DOMAINS: [&str; 2] = ["mysaturnus.com", "goyaledger.com"];
const PRODUCTION_PORT: &str = "8080";
const LOCAL_HOSTS: [&str; 2] = ["127.0.0.1", "localhost"];

pub struct Reply {
    pub status: u16,
    pub body: Value,
}

impl Reply {
    pub fn require(self, status: u16, what: &str) -> Result<Self, String> {
        self.require_ref(status, what)?;
        Ok(self)
    }

    pub fn require_ref(&self, status: u16, what: &str) -> Result<(), String> {
        if self.status != status {
            return Err(format!("{what} got {}: {}", self.status, self.body));
        }
        Ok(())
    }
}

pub struct Target {
    base_url: String,
    local_port: Option<u16>,
    agent: ureq::Agent,
}

impl Target {
    pub fn lab(base_url: &str) -> Result<Self, String> {
        let authority = base_url
            .split_once("://")
            .and_then(|(_, rest)| rest.split('/').next())
            .ok_or_else(|| format!("target {base_url:?} is not an http(s) URL"))?;
        let (host, port) = authority.rsplit_once(':').unwrap_or((authority, ""));
        let is_production = PRODUCTION_HOSTS.contains(&host)
            || PRODUCTION_DOMAINS
                .iter()
                .any(|domain| host.ends_with(domain))
            || port == PRODUCTION_PORT;
        if is_production {
            return Err(format!("refusing to attack production target {base_url}"));
        }
        let is_this_machine = LOCAL_HOSTS.contains(&host);
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            local_port: port.parse().ok().filter(|_| is_this_machine),
            agent: ureq::agent(),
        })
    }

    pub fn warm_connection(&self) -> Result<Self, String> {
        let connection = Self {
            base_url: self.base_url.clone(),
            local_port: self.local_port,
            agent: ureq::agent(),
        };
        connection.get("/health")?;
        Ok(connection)
    }

    pub fn local_port(&self) -> Option<u16> {
        self.local_port
    }

    pub fn base_url(&self) -> &str {
        &self.base_url
    }

    pub fn get(&self, path: &str) -> Result<Reply, String> {
        read_reply(path, self.agent.get(&self.url(path)).call())
    }

    pub fn post(&self, path: &str, body: &Value) -> Result<Reply, String> {
        read_reply(path, self.agent.post(&self.url(path)).send_json(body))
    }

    fn url(&self, path: &str) -> String {
        format!("{}{path}", self.base_url)
    }
}

fn read_reply(path: &str, result: Result<ureq::Response, ureq::Error>) -> Result<Reply, String> {
    let response = match result {
        Ok(response) => response,
        Err(ureq::Error::Status(_, response)) => response,
        Err(error) => return Err(format!("{path} unreachable: {error}")),
    };
    let status = response.status();
    let body = response.into_json().map_err(|error| {
        format!("{path} answered {status} with a body that is not JSON: {error}")
    })?;
    Ok(Reply { status, body })
}

#[cfg(test)]
mod tests {
    use super::Target;

    #[test]
    fn refuses_production_and_accepts_a_lab_node() {
        let production = [
            "https://wallet.mysaturnus.com/api/v1",
            "https://v0:8080/api/v1",
            "http://127.0.0.1:8080/api/v1",
            "http://162.254.32.12:18080/api/v1",
            "https://api.goyaledger.com/api/v1",
            "127.0.0.1:9700",
        ];
        assert!(production.iter().all(|url| Target::lab(url).is_err()));
        assert!(Target::lab("http://127.0.0.1:9700/api/v1").is_ok());
    }
}
