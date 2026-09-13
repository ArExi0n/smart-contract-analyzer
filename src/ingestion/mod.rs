use crate::{CompilerManager, ProjectType, SentinelError};
use std::path::PathBuf;

#[derive(Debug)]
pub struct DiscoveredProject {
    pub root: String,
    pub project_type: ProjectType,
    pub source_files: Vec<PathBuf>,
    pub remappings: Vec<String>,
}

pub struct ProjectDiscoverer;

impl ProjectDiscoverer {
    pub fn discover(root: &Path) -> Result<DiscoveredProject, SentinelError> {
        let project_type = CompilerManager::detect_project(root);
        let (src_dirs, exclude_dirs) = match &project_type {
            ProjectType::Foundry => {
                let src = Self::parse_foundry_src(root).unwrap_or_else(|| "src".to_string());
                (vec![src], vec!["test", "script", "lib"])
            }
            ProjectType::Hardhat => (
                vec!["contracts".to_string()],
                vec!["node_modules", "artifacts", "cache"],
            ),
            ProjectType::Bare => (vec![".".to_string()], vec!["node_modules", "lib", ".git"]),
            ProjectType::Unknown => (vec![".".to_string()], vec!["node_modules", ".git"]),
        };

        let mut source_files = Vec::new();
        for src_dir in src_dirs {
            let search_roots = root.join(src_dir);
            if search_roots.exists() {}
                for entry in walkdir::WalkDir::new(&searcg_roots).into_iter().filter_map(|e| e.ok())

        }
    }
}
