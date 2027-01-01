use gtk::{glib, prelude::*};
use snitch_core::protocol::{Reply, Request};
use std::rc::Rc;

type Done = Box<dyn FnOnce(Result<Reply, String>)>;

/// How the views reach the service. Whoever makes it decides over which connection; the
/// answer has to come back on the main thread.
#[derive(Clone)]
pub struct Backend {
    send: Rc<dyn Fn(Request, Done)>,
}

impl Backend {
    pub fn new(send: impl Fn(Request, Done) + 'static) -> Self {
        Self { send: Rc::new(send) }
    }

    pub(crate) fn send(
        &self,
        request: Request,
        done: impl FnOnce(Result<Reply, String>) + 'static,
    ) {
        (self.send)(request, Box::new(done));
    }

    /// For a request that only changes something: a failure is shown where the widget is.
    pub(crate) fn change(&self, request: Request, near: &impl glib::object::IsA<gtk::Widget>) {
        let near = near.as_ref().downgrade();
        self.send(request, move |reply| {
            if let (Err(problem), Some(near)) = (reply, near.upgrade()) {
                crate::ui::complain(&near, &problem);
            }
        });
    }
}

impl std::fmt::Debug for Backend {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("Backend")
    }
}
