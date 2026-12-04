/*++

Licensed under the Apache-2.0 license.

File Name:

    code_gen.rs

Abstract:

    File contains code generation routines for X509 Templates

--*/

use crate::lz4;
use crate::tbs::TbsTemplate;
use convert_case::{Case, Casing};
use quote::{__private::TokenStream, format_ident, quote};
use std::{path::Path, process::Command};

pub struct Lz4Dict<'a> {
    pub name: &'a str,
    pub bytes: &'a [u8],
}

// Code Generator
pub struct CodeGen {}

impl CodeGen {
    /// Generate code
    ///
    /// # Arguments
    ///
    /// * `type_name` - Type Name,
    /// * `template` - To Be Signed template
    /// * `out_path` - Output Path
    pub fn gen_code(type_name: &str, template: TbsTemplate, out_path: &str) {
        Self::gen_code_with_lz4(type_name, template, None, out_path);
    }

    /// Generate code with optional LZ4 dictionary compression
    pub fn gen_code_with_lz4(
        type_name: &str,
        template: TbsTemplate,
        dict: Option<Lz4Dict<'_>>,
        out_path: &str,
    ) {
        let file_name = format!("{}.rs", type_name.to_case(Case::Snake));
        let file_path = Path::new(out_path).join(file_name);
        std::fs::write(&file_path, Self::code(type_name, template, dict)).unwrap();
        let _ = Command::new("rustfmt")
            .arg("--emit=files")
            .arg("--edition=2024")
            .arg(file_path)
            .status();
    }

    /// Generate shared LZ4 prefix dictionaries file (`lz4_dicts.rs`)
    pub fn gen_dicts(dicts: &[Lz4Dict<'_>], out_path: &str) {
        let file_path = Path::new(out_path).join("lz4_dicts.rs");
        let entries = dicts.iter().map(|d| {
            let ident = format_ident!("{}", d.name);
            let bytes = d.bytes;
            quote! {
                #[allow(dead_code)]
                pub const #ident: &[u8] = &[#(#bytes,)*];
            }
        });
        let code = quote! {
            #[doc = "++

Licensed under the Apache-2.0 license.

Abstract:

    Regenerate the dictionaries with: cargo run -p caliptra-x509-gen

--"]
            #(#entries)*
        }
        .to_string();
        std::fs::write(&file_path, code).unwrap();
        let _ = Command::new("rustfmt")
            .arg("--emit=files")
            .arg("--edition=2024")
            .arg(file_path)
            .status();
    }

    fn code(type_name: &str, template: TbsTemplate, dict: Option<Lz4Dict<'_>>) -> String {
        let type_name = format_ident!("{}", type_name);
        let param_name = format_ident!("{}Params", type_name);

        let param_vars = template.params().iter().map(|p| {
            let name = format_ident!("{}", p.name.to_case(Case::Snake));
            let value = p.len;
            quote! {
               #name: &'a[u8; #value],
            }
        });

        let offset_consts = template.params().iter().map(|p| {
            let name = format_ident!("{}_OFFSET", p.name.to_uppercase());
            let value = p.offset;
            quote! {
               const #name: usize = #value;
            }
        });

        let len_consts: Vec<TokenStream> = template
            .params()
            .iter()
            .map(|p| {
                let name = format_ident!("{}_LEN", p.name.to_uppercase());
                let value = p.len;
                quote! {
                   const #name: usize = #value;
                }
            })
            .collect();

        let apply_calls = template.params().iter().map(|p| {
            let name = format_ident!("{}", p.name.to_case(Case::Snake));
            let len = format_ident!("{}_LEN", p.name.to_uppercase());
            let offset = format_ident!("{}_OFFSET", p.name.to_uppercase());
            quote!(
                 apply_slice::<{Self::#offset}, {Self::#len}>(&mut self.tbs, params.#name);
            )
        });

        let tbs_len = template.tbs().len();
        let tbs_len_const = quote!(
            pub const TBS_TEMPLATE_LEN: usize = #tbs_len;
        );

        // Generate template constants and new() body
        let (template_consts, new_body) = if let Some(dict) = dict {
            let compressed = lz4::compress_with_dict(template.tbs(), dict.bytes);
            let roundtrip = lz4::decompress_with_dict(&compressed, dict.bytes, tbs_len);
            assert_eq!(
                roundtrip,
                template.tbs(),
                "LZ4 roundtrip mismatch for {type_name}"
            );
            let dict_ident = format_ident!("{}", dict.name);

            let template_consts = quote!(
                const TBS_TEMPLATE_LZ4: &'static [u8] = &[#(#compressed,)*];

                #[cfg(test)]
                const TBS_TEMPLATE: [u8; Self::TBS_TEMPLATE_LEN] = {
                    let mut result = [0u8; Self::TBS_TEMPLATE_LEN];
                    crate::lz4::decompress(
                        Self::TBS_TEMPLATE_LZ4,
                        crate::lz4::dicts::#dict_ident,
                        &mut result,
                    );
                    result
                };
            );

            let new_body = quote!(
                pub fn new(params: &#param_name) -> Self {
                    let mut tbs = [0u8; Self::TBS_TEMPLATE_LEN];
                    crate::lz4::decompress(
                        Self::TBS_TEMPLATE_LZ4,
                        crate::lz4::dicts::#dict_ident,
                        &mut tbs,
                    );
                    let mut template = Self { tbs };
                    template.apply(params);
                    template
                }
            );

            (template_consts, new_body)
        } else if let (Some(before_key), Some(after_key)) =
            (template.tbs_before_key(), template.tbs_after_key())
        {
            let template_consts = quote!(
                const TBS_TEMPLATE_BEFORE_KEY: [u8; Self::PUBLIC_KEY_OFFSET] = [#(#before_key,)*];
                const TBS_TEMPLATE_AFTER_KEY_LEN: usize = Self::TBS_TEMPLATE_LEN - Self::PUBLIC_KEY_OFFSET - Self::PUBLIC_KEY_LEN;
                const TBS_TEMPLATE_AFTER_KEY: [u8; Self::TBS_TEMPLATE_AFTER_KEY_LEN] = [#(#after_key,)*];

                #[cfg(test)]
                const TBS_TEMPLATE: [u8; Self::TBS_TEMPLATE_LEN] = {
                    let mut result = [0x5F_u8; Self::TBS_TEMPLATE_LEN];
                    let before = Self::TBS_TEMPLATE_BEFORE_KEY;
                    let after = Self::TBS_TEMPLATE_AFTER_KEY;
                    let mut i = 0;
                    while i < before.len() {
                        result[i] = before[i];
                        i += 1;
                    }
                    i = 0;
                    while i < after.len() {
                        result[Self::PUBLIC_KEY_OFFSET + Self::PUBLIC_KEY_LEN + i] = after[i];
                        i += 1;
                    }
                    result
                };
            );

            let new_body = quote!(
                pub fn new(params: &#param_name) -> Self {
                    let mut tbs = [0x5F_u8; Self::TBS_TEMPLATE_LEN];
                    tbs[..Self::PUBLIC_KEY_OFFSET].copy_from_slice(&Self::TBS_TEMPLATE_BEFORE_KEY);
                    tbs[Self::PUBLIC_KEY_OFFSET + Self::PUBLIC_KEY_LEN..].copy_from_slice(&Self::TBS_TEMPLATE_AFTER_KEY);
                    let mut template = Self { tbs };
                    template.apply(params);
                    template
                }
            );

            (template_consts, new_body)
        } else {
            let tbs = template.tbs();
            let template_consts = quote!(
                const TBS_TEMPLATE: [u8; Self::TBS_TEMPLATE_LEN] = [#(#tbs,)*];
            );

            let new_body = quote!(
                pub fn new(params: &#param_name) -> Self {
                    let mut template = Self {
                        tbs: Self::TBS_TEMPLATE,
                    };
                    template.apply(params);
                    template
                }
            );

            (template_consts, new_body)
        };

        quote!(
            #[doc = "++

Licensed under the Apache-2.0 license.

Abstract:

    Regenerate the template with: cargo run -p caliptra-x509-gen

--"]
            #[allow(clippy::needless_lifetimes)]
            pub struct #param_name<'a> {
                #(pub #param_vars)*
            }

            impl #param_name<'_>{
                #(pub #len_consts)*
            }

            pub struct #type_name {
                tbs: [u8; Self::TBS_TEMPLATE_LEN],
            }

            impl #type_name {
                #(#offset_consts)*
                #(#len_consts)*
                #tbs_len_const
                #template_consts

                #new_body

                pub fn sign<Sig, Error>(
                    &self,
                    sign_fn: impl Fn(&[u8]) -> Result<Sig, Error>,
                ) -> Result<Sig, Error> {
                    sign_fn(&self.tbs)
                }

                pub fn tbs(&self) -> &[u8] {
                    &self.tbs
                }

                fn apply(&mut self, params: &#param_name) {
                    #[inline(always)]
                    fn apply_slice<const OFFSET: usize, const LEN: usize>(buf: &mut [u8; #tbs_len], val: &[u8; LEN]) {
                        buf[OFFSET..OFFSET + LEN].copy_from_slice(val);
                    }

                    #(#apply_calls)*
                }
            }
        )
        .to_string()
    }
}
