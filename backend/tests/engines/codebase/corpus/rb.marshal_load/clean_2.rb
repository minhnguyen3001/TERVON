# SYNTHETIC evaluation snippet for TERVON: invented code, not from any real project.

class Handler
  def copy(params)
    Marshal.load(Marshal.dump(params))
  end
end
