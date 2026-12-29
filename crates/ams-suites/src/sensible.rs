// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

//! Le message sensible : ce qu'un renvoi ne fait jamais suivre.
//!
//! # CE QU'ON CHERCHE, ET POURQUOI LE SUJET SEUL
//!
//! Un code de connexion, un lien de réinitialisation de mot de passe, une
//! alerte de connexion : renvoyés vers une boîte moins protégée, ils donnent le
//! compte à qui tient cette boîte. Le message reste dans la boîte d'ici — la
//! copie est toujours gardée — ; seul le renvoi y renonce.
//!
//! **LE SUJET SEUL** : ces messages se nomment dans leur sujet, parce que c'est
//! ce qu'un humain lit d'abord. Lire le corps demanderait d'en défaire la
//! structure MIME et le codage, pour un gain faible et des faux positifs de
//! plus.
//!
//! # UN FILTRE PAR PRÉCAUTION
//!
//! Il préfère ne pas renvoyer une lettre d'information qui parle de mot de
//! passe plutôt que renvoyer un code d'accès. Une erreur dans ce sens ne perd
//! rien.

use alloc::string::String;

/// Les formules qui font d'un message un message sensible, **sans
/// diacritiques et en minuscules** : le sujet est ramené à cette forme avant
/// d'être confronté.
///
/// Français, anglais, allemand, italien, espagnol.
pub const FORMULES: &[&str] = &[
    // Français
    "code de verification",
    "code de confirmation",
    "code de securite",
    "code d'acces",
    "code d'activation",
    "code a usage unique",
    "code de connexion",
    "code temporaire",
    "mot de passe",
    "reinitialis",
    "double authentification",
    "authentification a deux",
    "nouvelle connexion",
    "connexion inhabituelle",
    "tentative de connexion",
    "nouvel appareil",
    "alerte de securite",
    "verifiez votre",
    "confirmez votre adresse",
    // Anglais
    "verification code",
    "confirmation code",
    "security code",
    "login code",
    "sign-in code",
    "sign in code",
    "access code",
    "activation code",
    "one-time",
    "one time pass",
    "passcode",
    "password",
    "two-factor",
    "two factor",
    "2-step",
    "new sign-in",
    "new sign in",
    "new login",
    "sign-in attempt",
    "login attempt",
    "unusual sign-in",
    "unusual activity",
    "security alert",
    "new device",
    "verify your",
    "confirm your email",
    "reset your",
    // Allemand
    "bestatigungscode",
    "sicherheitscode",
    "verifizierungscode",
    "anmeldecode",
    "einmalcode",
    "passwort",
    "kennwort",
    "neue anmeldung",
    "anmeldeversuch",
    "neues gerat",
    "zurucksetzen",
    "sicherheitswarnung",
    // Italien
    "codice di verifica",
    "codice di sicurezza",
    "codice di accesso",
    "codice di conferma",
    "nuovo accesso",
    "reimposta",
    // Espagnol
    "codigo de verificacion",
    "codigo de seguridad",
    "codigo de acceso",
    "contrasena",
    "inicio de sesion",
    "nuevo dispositivo",
    "restablecer",
];

/// Les jetons courts qui ne comptent que comme MOTS entiers : `otp` dans
/// `shotput` ne dit rien, `OTP` seul dit tout.
pub const MOTS: &[&str] = &["otp", "2fa", "mfa", "pin"];

/// Ce sujet est-il celui d'un message sensible ?
#[must_use]
pub fn est_sensible(sujet: &str) -> bool {
    let plat = aplatir(sujet);
    FORMULES.iter().any(|formule| plat.contains(formule))
        || plat
            .split(|c: char| !c.is_ascii_alphanumeric())
            .any(|mot| MOTS.contains(&mot))
}

/// Le texte en minuscules, les lettres accentuées ramenées à leur base latine,
/// les apostrophes typographiques ramenées à l'apostrophe droite.
#[must_use]
pub fn aplatir(texte: &str) -> String {
    let mut plat = String::with_capacity(texte.len());
    for c in texte.chars().flat_map(char::to_lowercase) {
        match c {
            'à' | 'á' | 'â' | 'ã' | 'ä' | 'å' => plat.push('a'),
            'ç' => plat.push('c'),
            'è' | 'é' | 'ê' | 'ë' => plat.push('e'),
            'ì' | 'í' | 'î' | 'ï' => plat.push('i'),
            'ñ' => plat.push('n'),
            'ò' | 'ó' | 'ô' | 'õ' | 'ö' => plat.push('o'),
            'ù' | 'ú' | 'û' | 'ü' => plat.push('u'),
            'ý' | 'ÿ' => plat.push('y'),
            'ß' => plat.push_str("ss"),
            '\u{2019}' | '\u{2018}' | '\u{b4}' => plat.push('\''),
            '\u{2010}' | '\u{2011}' | '\u{2013}' => plat.push('-'),
            autre => plat.push(autre),
        }
    }
    plat
}

#[cfg(test)]
mod tests;
