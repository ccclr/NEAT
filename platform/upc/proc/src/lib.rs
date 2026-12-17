#![doc(html_no_source)] // remove it upon open-source
#![allow(dead_code)]

//! Procedural macros for UPC payload type tagging.
//!
//! `lyquor-upc-proc` keeps the derive-time glue for serializable UPC payloads out of the runtime
//! crate. The `type_tagged` attribute adds the workspace serde derives and implements the
//! `lyquor_upc::TypeTagged` typetag hook, letting multicast request and response handlers recover
//! typed payloads through dynamic dispatch without each caller repeating the boilerplate.

/// Derive UPC type tagging support for a serializable struct.
#[proc_macro_attribute]
pub fn type_tagged(_attr: proc_macro::TokenStream, item: proc_macro::TokenStream) -> proc_macro::TokenStream {
    let struct_ = syn::parse_macro_input!(item as syn::DeriveInput);
    let name = &struct_.ident;
    quote::quote! {
        #[derive(lyquor_primitives::Serialize, lyquor_primitives::Deserialize)]
        #[serde(crate = "lyquor_primitives::serde")]
        #struct_

        const _: () = {
            use lyquor_upc::{typetag, TypeTagged};
            #[typetag::serde]
            impl TypeTagged for #name {
                fn as_any(&self) -> &dyn std::any::Any {
                    self
                }
            }
        };
    }
    .into()
}
