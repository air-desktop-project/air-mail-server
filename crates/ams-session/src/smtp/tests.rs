//! Le témoin des conclusions SCRAM des essais de la session SMTP.

std::thread_local! {
    /// Ce que la session a dit à la politique de chaque échange SCRAM
    /// conclu, dans l'ordre — le `client-first-bare` et l'issue.
    ///
    /// **PAR FIL**, parce que chaque essai tourne sur le sien : un registre
    /// partagé mêlerait les conclusions d'essais parallèles.
    pub(super) static CONCLUSIONS: core::cell::RefCell<std::vec::Vec<(std::vec::Vec<u8>, crate::IssueScram)>> =
        const { core::cell::RefCell::new(std::vec::Vec::new()) };
}

/// Les conclusions SCRAM dites à la politique sur ce fil, jusqu'ici.
pub(super) fn conclusions() -> std::vec::Vec<(std::vec::Vec<u8>, crate::IssueScram)> {
    CONCLUSIONS.with(|liste| liste.borrow().clone())
}
