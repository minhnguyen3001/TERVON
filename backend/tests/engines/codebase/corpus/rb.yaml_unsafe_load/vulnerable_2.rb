# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def import(request)
    Psych.unsafe_load(request.body.read)
  end
end
